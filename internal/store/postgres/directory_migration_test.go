package postgres

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/martinthommesen/openmsp/schemas"
)

// Run the full directory upgrade against the original relationships. Private
// temporary tables let these failure cases run concurrently with the API suite.
func TestDirectoryMigration(t *testing.T) {
	dsn := os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN")
	if dsn == "" {
		t.Skip("OPENMSP_TEST_PG_ADMIN_DSN not set")
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var upgrade string
	for _, mig := range []string{schemas.PostgresDirectoryGroups, schemas.PostgresDirectoryAccess, schemas.PostgresRoleLabels} {
		body, err := migrationBody(schemas.SQLMigration{SQL: mig})
		if err != nil {
			t.Fatal(err)
		}
		upgrade += strings.ReplaceAll(body, "public.", "pg_temp.") + "\n"
	}
	for _, tc := range []struct{ name, setup, code string }{
		{"provisioned", "", ""},
		{"group missing", `UPDATE scim_group_role_mappings SET scim_group_key='absent'`, "23502"},
		{"same label", `UPDATE scim_group_role_mappings SET scim_group_key='Reviewers'`, "21000"},
		{"same relation", `UPDATE scim_external_identities SET display_label='Operations' WHERE scim_external_id='north';
        INSERT INTO scim_group_role_mappings SELECT tenant_id,'operations',spicedb_relation FROM scim_group_role_mappings`, "23505"},
		{"team missing", `DELETE FROM teams`, "P0001"},
		{"unlinked member", `UPDATE scim_external_identities SET raw_groups_json=jsonb_build_array(gen_random_uuid())`, "P0001"},
		{"pending delivery", `INSERT INTO command_deliveries VALUES ('{"action":"upsert_relationships"}')`, "P0001"},
		{"duplicate direct grant", `INSERT INTO party_roles VALUES (1,2,'client_admin','approved'),(1,2,'client_admin','approved')`, "23505"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `
            SET LOCAL search_path=pg_temp,pg_catalog;
            CREATE TEMP TABLE teams(tenant_id int,id uuid,PRIMARY KEY(tenant_id,id));
            CREATE TEMP TABLE scim_external_identities(
                tenant_id int,resource_kind text,internal_entity_id uuid,
                scim_external_id text, display_label text,active boolean DEFAULT true,
                raw_groups_json jsonb DEFAULT '[]',
                UNIQUE(tenant_id,resource_kind,internal_entity_id));
            CREATE TEMP TABLE scim_group_role_mappings(tenant_id int,scim_group_key text, spicedb_relation text);
            CREATE TEMP TABLE command_idempotency_ledger(status_code text,rpc_method text,response_bytes bytea,updated_at timestamptz);
            CREATE TEMP TABLE command_deliveries(payload jsonb);
            CREATE TEMP TABLE subject_encryption_keys(tenant_id int, subject_pseudonym_id int,key_state text);
            CREATE TEMP TABLE usage_seat_events(tenant_id int,subject_id int,source text,active boolean,effective_at int,id int);
            CREATE TEMP TABLE party_roles(tenant_id int,engaged_subject_id int,spicedb_relation text,status text,role_name text);
            CREATE TEMP TABLE oncall_schedules(tenant_id int,team_id uuid,FOREIGN KEY(tenant_id,team_id) REFERENCES teams(tenant_id,id) ON DELETE CASCADE);
            CREATE TEMP TABLE escalation_policies(tenant_id int,team_id uuid,FOREIGN KEY(tenant_id,team_id) REFERENCES teams(tenant_id,id) ON DELETE CASCADE);
            CREATE TEMP TABLE incident_pages(tenant_id int,team_id uuid,FOREIGN KEY(tenant_id,team_id) REFERENCES teams(tenant_id,id) ON DELETE CASCADE);
            INSERT INTO scim_external_identities(tenant_id,resource_kind,internal_entity_id,scim_external_id,display_label)
                VALUES (1,'Group',gen_random_uuid(),'north','Reviewers'),(1,'Group',gen_random_uuid(),'south','Reviewers'),
                       (2,'Group',gen_random_uuid(),'north','Reviewers');
            INSERT INTO teams SELECT tenant_id,internal_entity_id FROM scim_external_identities;
            INSERT INTO scim_group_role_mappings VALUES (1,' NORTH ','client_approver');
            INSERT INTO subject_encryption_keys VALUES (1,2,'shredded'),(2,2,'active'),(1,3,'active');
            INSERT INTO party_roles VALUES
                (1,2,'client_approver','revoked','Old name'),
                (1,3,'client_requester','approved','Requester'),
                (2,2,'client_approver','approved','Operator');
            INSERT INTO usage_seat_events VALUES (1,2,'directory',true,1,1),(1,2,'directory',false,1,2),(2,2,'directory',true,1,3);
            INSERT INTO command_idempotency_ledger(status_code,rpc_method,response_bytes)
                VALUES ('COMPLETED','/openmsp.v1.PartyService/UpsertScimGroupRoleMapping','old'),
                       ('COMPLETED','/openmsp.v1.PartyService/UpsertPartyRole','old role'),
                       ('COMPLETED','/openmsp.v1.PartyService/RevokePartyRole','keep');
            `+tc.setup); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, upgrade)
			if tc.code != "" {
				var pg *pgconn.PgError
				if !errors.As(err, &pg) || pg.Code != tc.code {
					t.Fatalf("wanted %s, got %v", tc.code, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var ok bool
			if err := tx.QueryRow(ctx, `SELECT
               (SELECT bool_and(directory_disabled=(tenant_id=1 AND subject_pseudonym_id=2)) FROM subject_encryption_keys)
               AND (SELECT count(*)=3 AND bool_and(
                 CASE WHEN rpc_method='/openmsp.v1.PartyService/RevokePartyRole'
                    THEN status_code='COMPLETED' AND response_bytes='keep'
                    ELSE response_bytes IS NULL AND status_code='REDACTED' END)
                 FROM command_idempotency_ledger)
               AND (SELECT count(*)=3 AND bool_and(role_name = CASE
                    WHEN tenant_id=2 THEN 'Operator' WHEN engaged_subject_id=2 THEN '' ELSE 'Requester' END)
                 FROM party_roles)
               AND (SELECT group_id=(SELECT internal_entity_id FROM scim_external_identities WHERE tenant_id=1 AND scim_external_id='north')
                    FROM scim_group_role_mappings)`).Scan(&ok); err != nil || !ok {
				t.Fatalf("grant or disabled state misattributed: %v", err)
			}
			if _, err := tx.Exec(ctx, `DELETE FROM scim_external_identities WHERE tenant_id=1 AND scim_external_id='north'`); err != nil {
				t.Fatal(err)
			}
			if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM scim_group_role_mappings)`).Scan(&ok); err != nil || !ok {
				t.Fatalf("orphaned mapping: %v", err)
			}
		})
	}
}
