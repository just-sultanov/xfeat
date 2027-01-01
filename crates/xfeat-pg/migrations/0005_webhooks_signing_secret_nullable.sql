-- XF-25: allow emergency secret deletion to unlink webhooks without deleting
-- webhook rows or delivery history. `webhooks.signing_secret_id` becomes
-- nullable; the tenant FK clears only `signing_secret_id` on secret deletion
-- (`ON DELETE SET NULL (signing_secret_id)`) while `organization_id` and the
-- generated `expected_delivery_mode` remain populated. PostgreSQL rejects
-- `ON DELETE SET NULL` on a foreign key containing a generated column, so the
-- FK references `(organization_id, signing_secret_id)` and the existing
-- BEFORE trigger enforces the `webhook_signing` delivery mode.

DO $$
DECLARE
    constraint_name TEXT;
BEGIN
    SELECT c.conname
    INTO constraint_name
    FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname = 'public'
        AND t.relname = 'webhooks'
        AND c.contype = 'f'
        AND c.confrelid = 'public.secrets'::regclass
        AND array_length(c.conkey, 1) = 3;
    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.webhooks DROP CONSTRAINT %I', constraint_name);
    END IF;
END
$$;

-- XF-25: scope secret identity per organization so a UUID used by one tenant
-- cannot leak existence through the global primary key when another tenant
-- creates its own secret with the same UUID. Drop the redundant two-column
-- unique constraint and promote the tenant-scoped key to the primary key;
-- the webhook FK added below references this primary key.
ALTER TABLE public.secrets DROP CONSTRAINT secrets_pkey;
ALTER TABLE public.secrets DROP CONSTRAINT IF EXISTS secrets_organization_id_id_key;
ALTER TABLE public.secrets ADD CONSTRAINT secrets_pkey PRIMARY KEY (organization_id, id);

ALTER TABLE public.webhooks ALTER COLUMN signing_secret_id DROP NOT NULL;

ALTER TABLE public.webhooks ADD CONSTRAINT webhooks_signing_secret_reference_fkey FOREIGN KEY (
    organization_id,
    signing_secret_id
) REFERENCES public.secrets(organization_id, id) ON DELETE SET NULL (signing_secret_id);

CREATE OR REPLACE FUNCTION trigger_function_webhooks_secret_project_check()
RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, public
AS $$
DECLARE
    s_project_id UUID;
    s_shareable UUID[];
    s_delivery_mode TEXT;
BEGIN
    IF NEW.signing_secret_id IS NULL THEN
        IF NEW.is_active THEN
            RAISE EXCEPTION 'Active webhook requires signing_secret_id';
        END IF;
        RETURN NEW;
    END IF;
    SELECT project_id, shareable_with_project_ids, delivery_mode
    INTO s_project_id, s_shareable, s_delivery_mode
    FROM secrets
    WHERE organization_id = NEW.organization_id AND id = NEW.signing_secret_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Signing secret % not found in organization %', NEW.signing_secret_id, NEW.organization_id;
    END IF;
    IF s_delivery_mode IS DISTINCT FROM 'webhook_signing' THEN
        RAISE EXCEPTION 'Signing secret % must have delivery_mode webhook_signing', NEW.signing_secret_id;
    END IF;
    IF NOT NEW.is_active THEN
        RETURN NEW;
    END IF;
    IF s_project_id IS DISTINCT FROM NEW.project_id
        AND NOT (s_project_id IS NULL AND NEW.project_id = ANY(s_shareable)) THEN
        RAISE EXCEPTION 'Signing secret % is not scoped for webhook project %', NEW.signing_secret_id, NEW.project_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION trigger_function_secrets_protect_webhooks()
RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.delivery_mode IS DISTINCT FROM OLD.delivery_mode
        AND EXISTS (
            SELECT 1
            FROM webhooks w
            WHERE w.organization_id = NEW.organization_id AND w.signing_secret_id = NEW.id
        ) THEN
        RAISE EXCEPTION 'Cannot change delivery_mode of secret % while webhooks reference it', NEW.id;
    END IF;
    IF EXISTS (
        SELECT 1
        FROM webhooks w
        WHERE w.organization_id = NEW.organization_id
            AND w.signing_secret_id = NEW.id
            AND w.is_active
            AND NEW.project_id IS DISTINCT FROM w.project_id
            AND NOT (NEW.project_id IS NULL AND w.project_id = ANY(NEW.shareable_with_project_ids))
    ) THEN
        RAISE EXCEPTION 'Cannot change scope of secret % while active webhooks depend on it', NEW.id;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER trigger_secrets_protect_webhooks ON secrets;
CREATE TRIGGER trigger_secrets_protect_webhooks BEFORE UPDATE OF project_id, shareable_with_project_ids, delivery_mode ON secrets FOR EACH ROW EXECUTE FUNCTION trigger_function_secrets_protect_webhooks();
