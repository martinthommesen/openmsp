package postgres

import (
	"strings"
	"testing"

	"github.com/martinthommesen/openmsp/schemas"
)

func TestMeteredKeyMigration(t *testing.T) {
	ctx := t.Context()
	conn := migrationTestConn(t)
	defer conn.Close(ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	body := strings.ReplaceAll(tempTableUpgrade(t, schemas.PostgresMeterRegisteredKeys), "app.record_metered_key", "pg_temp.record_metered_key")
	_, err = tx.Exec(ctx, `
    SET LOCAL search_path=pg_temp,pg_catalog;
    CREATE TEMP TABLE subject_encryption_keys (
      tenant_id int,subject_pseudonym_id int,key_state text,wrapped_dek_ciphertext text,
      created_at timestamptz DEFAULT '2026-02-01Z',shredded_at timestamptz);
    CREATE TEMP TABLE usage_seat_events (
      id bigint GENERATED ALWAYS AS IDENTITY,tenant_id int,subject_id int,source text,effective_at timestamptz,active boolean);
    CREATE FUNCTION pg_temp.record_metered_key() RETURNS trigger LANGUAGE plpgsql AS
      $$ BEGIN RETURN NULL; END; $$;
    CREATE TRIGGER usage_key_event AFTER INSERT ON subject_encryption_keys
       FOR EACH ROW EXECUTE FUNCTION pg_temp.record_metered_key();
    INSERT INTO subject_encryption_keys(tenant_id,subject_pseudonym_id,key_state,wrapped_dek_ciphertext)
     VALUES(1,1,'active',NULL),(1,2,'active','held'),(2,1,'shredded',NULL);
    INSERT INTO usage_seat_events(tenant_id,subject_id,source,effective_at,active)
     SELECT tenant_id,subject_pseudonym_id,'key',created_at,true FROM subject_encryption_keys;
    INSERT INTO usage_seat_events(tenant_id,subject_id,source,effective_at,active)
     VALUES(2,1,'key','2026-03-01Z',false),(1,1,'directory','2026-03-01Z',true);
    `+body)
	if err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err := tx.QueryRow(ctx, `
    SELECT count(*)=6 AND
      count(*) FILTER(WHERE tenant_id=1 AND subject_id=1 AND source='key')=2 AND
      count(*) FILTER(WHERE source='directory' AND active)=1 AND
      (SELECT NOT active FROM usage_seat_events
        WHERE tenant_id=1 AND subject_id=1 AND source='key' AND effective_at<'2026-03-01Z'
        ORDER BY effective_at DESC,id DESC LIMIT 1)
    FROM usage_seat_events`).Scan(&ok); err != nil || !ok {
		t.Fatalf("expected one corrective event effective from the original reservation: %v", err)
	}
	if _, err := tx.Exec(ctx, `
    UPDATE subject_encryption_keys SET wrapped_dek_ciphertext='key' WHERE tenant_id=1 AND subject_pseudonym_id=1;
    UPDATE subject_encryption_keys SET wrapped_dek_ciphertext='rotated' WHERE tenant_id=1;
    UPDATE subject_encryption_keys SET key_state='shredded',wrapped_dek_ciphertext=NULL,shredded_at=clock_timestamp()
    WHERE tenant_id=1 AND subject_pseudonym_id=1;
  `); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `
    SELECT count(*)=8 AND (array_agg(active ORDER BY id) FILTER (WHERE id>6)) = ARRAY[true,false]
    FROM usage_seat_events`).Scan(&ok); err != nil || !ok {
		t.Fatalf("expected a single activation and erasure across key rotation: %v", err)
	}
}
