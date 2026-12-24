BEGIN;

-- Refuse an upgrade with unsupported profile formats or missing keys.
-- Active role holders may exist before their directory profile arrives.
ALTER TABLE public.subject_encryption_keys
    ADD COLUMN profile_version bigint NOT NULL DEFAULT 1 CHECK (profile_version > 0),
    ADD CONSTRAINT subject_profile_key CHECK (
        encrypted_profile_jwe IS NULL
        OR (key_state = 'active' AND wrapped_dek_ciphertext IS NOT NULL
            AND wrapped_dek_ciphertext <> '' AND encrypted_profile_jwe LIKE 'subdek:v1:%')
    );

-- SCIM treats case variants as the same external ID within a resource kind.
CREATE UNIQUE INDEX scim_external_id_case_unique
    ON public.scim_external_identities(tenant_id, resource_kind, lower(scim_external_id));

COMMIT;
