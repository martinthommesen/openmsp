package postgres

import (
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/schemas"
)

func TestSLARevisionMigration(t *testing.T) {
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
	body, err := migrationBody(schemas.SQLMigration{SQL: schemas.PostgresSLARevisions})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `
 SET LOCAL search_path=pg_temp,pg_catalog;
 CREATE TEMP TABLE business_calendars(tenant_id int,id int,weekly_windows jsonb, PRIMARY KEY(tenant_id,id));
 CREATE TEMP TABLE sla_policies(tenant_id int,id int,calendar_id int,valid_from timestamptz,valid_until timestamptz,version bigint,
    PRIMARY KEY(tenant_id,id),CONSTRAINT sla_policies_tenant_calendar_fkey FOREIGN KEY(tenant_id,calendar_id) REFERENCES business_calendars);
 CREATE TEMP TABLE work_items(tenant_id int,sla_policy_id int,CONSTRAINT work_items_tenant_sla_policy_fkey FOREIGN KEY(tenant_id,sla_policy_id) REFERENCES sla_policies);
 INSERT INTO business_calendars VALUES(1,1,'[{"days":[1,0,2],"start":"16:00","end":"08:00"},{"days":[3],"start":"11:11","end":"13:13"}]'),(1,2,'[]');
 INSERT INTO sla_policies VALUES(1,1,1,now(),NULL,2);
 INSERT INTO work_items VALUES(1,1);
 `+strings.ReplaceAll(body, "public.", "pg_temp."))
	if err != nil {
		t.Fatal(err)
	}
	var preserved bool
	err = tx.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(version=1 AND weekly_windows=CASE id WHEN 1 THEN
 '[{"days":[1,7,2],"start":"16:00","end":"08:00"},{"days":[3],"start":"11:11","end":"13:13"}]'::jsonb ELSE '[]'::jsonb END) FROM business_calendars`).Scan(&preserved)
	if err != nil || !preserved {
		t.Fatalf("calendar migration: preserved=%t err=%v", preserved, err)
	}
}
