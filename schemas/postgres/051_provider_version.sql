BEGIN;

ALTER TABLE public.providers
    ADD COLUMN version bigint NOT NULL DEFAULT 1 CHECK (version > 0);

COMMIT;
