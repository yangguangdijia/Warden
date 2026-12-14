-- Bounded retries of failed mutating steps under one ExecutionGrant.
--  * each grant carries max_step_retries (0..5): a mutating step may run once plus that many
--    retries, and only after its previous attempt was explicitly recorded as failed;
--  * execution_grant_uses records the attempt number and the reported outcome of each mutating
--    attempt (pending until the gateway reports succeeded/failed/unknown);
--  * the "one mutating use per step" unique index becomes "one use per (grant, step, attempt)".

-- Grants issued before this migration keep their once-only semantics (0 retries);
-- new grants always write the value explicitly (default 2).
ALTER TABLE execution_grants ADD COLUMN IF NOT EXISTS max_step_retries integer NOT NULL DEFAULT 0;
ALTER TABLE execution_grants ALTER COLUMN max_step_retries SET DEFAULT 2;
ALTER TABLE execution_grants DROP CONSTRAINT IF EXISTS execution_grants_max_step_retries_check;
ALTER TABLE execution_grants ADD CONSTRAINT execution_grants_max_step_retries_check
  CHECK (max_step_retries BETWEEN 0 AND 5);

ALTER TABLE execution_grant_uses ADD COLUMN IF NOT EXISTS attempt integer NOT NULL DEFAULT 1;
ALTER TABLE execution_grant_uses DROP CONSTRAINT IF EXISTS execution_grant_uses_attempt_check;
ALTER TABLE execution_grant_uses ADD CONSTRAINT execution_grant_uses_attempt_check CHECK (attempt BETWEEN 1 AND 6);
-- Uses recorded before this migration have no reported outcome: treat them as unknown so
-- they can never unlock a retry.
ALTER TABLE execution_grant_uses ADD COLUMN IF NOT EXISTS result text NOT NULL DEFAULT 'unknown';
ALTER TABLE execution_grant_uses ALTER COLUMN result SET DEFAULT 'pending';
ALTER TABLE execution_grant_uses DROP CONSTRAINT IF EXISTS execution_grant_uses_result_check;
ALTER TABLE execution_grant_uses ADD CONSTRAINT execution_grant_uses_result_check
  CHECK (result IN ('pending', 'succeeded', 'failed', 'unknown'));
ALTER TABLE execution_grant_uses ADD COLUMN IF NOT EXISTS result_at timestamptz;

DROP INDEX IF EXISTS execution_grant_uses_mutate_once;
CREATE UNIQUE INDEX IF NOT EXISTS execution_grant_uses_mutate_attempt
  ON execution_grant_uses(grant_id, tool, attempt) WHERE step_kind = 'mutate';

-- A use row is append-only except for settling a pending outcome exactly once.
CREATE OR REPLACE FUNCTION protect_execution_grant_uses() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'execution grant uses cannot be deleted';
  END IF;
  IF OLD.grant_id <> NEW.grant_id OR OLD.invocation_id <> NEW.invocation_id OR OLD.task_id <> NEW.task_id OR
     OLD.tool <> NEW.tool OR OLD.step_kind <> NEW.step_kind OR OLD.attempt <> NEW.attempt OR OLD.used_at <> NEW.used_at THEN
    RAISE EXCEPTION 'execution grant use binding fields are immutable';
  END IF;
  IF OLD.result <> NEW.result AND OLD.result <> 'pending' THEN
    RAISE EXCEPTION 'execution grant use outcome % is final', OLD.result;
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS protect_execution_grant_uses_trigger ON execution_grant_uses;
CREATE TRIGGER protect_execution_grant_uses_trigger BEFORE UPDATE OR DELETE ON execution_grant_uses
  FOR EACH ROW EXECUTE FUNCTION protect_execution_grant_uses();

-- max_step_retries is a binding field like max_executions.
CREATE OR REPLACE FUNCTION protect_execution_grants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'execution grants cannot be deleted';
  END IF;
  IF OLD.plan_id <> NEW.plan_id OR OLD.revision <> NEW.revision OR OLD.digest <> NEW.digest OR
     OLD.bot_id <> NEW.bot_id OR OLD.bot_version <> NEW.bot_version OR
     OLD.requested_by <> NEW.requested_by OR OLD.issued_by_user_id <> NEW.issued_by_user_id OR
     OLD.step_allowlist <> NEW.step_allowlist OR OLD.target_scope <> NEW.target_scope OR
     OLD.max_executions <> NEW.max_executions OR OLD.max_step_retries <> NEW.max_step_retries OR
     OLD.idempotency_key <> NEW.idempotency_key OR
     OLD.issued_at <> NEW.issued_at OR OLD.expires_at <> NEW.expires_at THEN
    RAISE EXCEPTION 'execution grant binding fields are immutable';
  END IF;
  IF OLD.task_id IS NOT NULL AND OLD.task_id IS DISTINCT FROM NEW.task_id THEN
    RAISE EXCEPTION 'execution grant task binding is immutable';
  END IF;
  IF NEW.executions_used < OLD.executions_used THEN
    RAISE EXCEPTION 'execution grant usage counter cannot decrease';
  END IF;
  IF OLD.status IN ('consumed', 'revoked', 'expired') AND NEW.status <> OLD.status THEN
    RAISE EXCEPTION 'execution grant terminal state % cannot transition to %', OLD.status, NEW.status;
  END IF;
  IF OLD.status = 'active' AND NEW.status = 'issued' THEN
    RAISE EXCEPTION 'execution grant cannot revert from active to issued';
  END IF;
  RETURN NEW;
END;
$$;
