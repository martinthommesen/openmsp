BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- Snapshot existing alarms as the first revision. Earlier relay records
-- reused fixed numbers and cannot establish a reliable per-alarm sequence.
ALTER TABLE public.signals_alarms
    ADD COLUMN version bigint NOT NULL DEFAULT 1 CHECK (version > 0);

COMMIT;
