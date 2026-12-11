-- P0 ExecutionGrant model: plan-revision execution authorization, replay protection, and task binding.

ALTER TABLE plan_decisions DROP CONSTRAINT IF EXISTS plan_decisions_decision_check;
ALTER TABLE plan_decisions ADD CONSTRAINT plan_decisions_decision_check
  CHECK (decision IN ('return', 'reject', 'approve'));

CREATE TABLE execution_grants (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  plan_id           uuid NOT NULL,
  revision          integer NOT NULL CHECK (revision > 0),
  digest            text NOT NULL,
  bot_id            uuid NOT NULL REFERENCES bots(id),
  bot_version       integer NOT NULL,
  requested_by      uuid NOT NULL REFERENCES users(id),
  task_id           uuid UNIQUE REFERENCES tasks(id),
  step_allowlist    text[] NOT NULL CHECK (cardinality(step_allowlist) > 0),
  target_scope      jsonb NOT NULL DEFAULT '{}',
  max_executions    integer NOT NULL DEFAULT 1 CHECK (max_executions > 0),
  executions_used   integer NOT NULL DEFAULT 0 CHECK (executions_used >= 0 AND executions_used <= max_executions),
  idempotency_key   text NOT NULL,
  status            text NOT NULL CHECK (status IN ('issued', 'active', 'consumed', 'revoked', 'expired')),
  issued_by_user_id uuid NOT NULL REFERENCES users(id),
  issued_by         text NOT NULL,
  issued_at         timestamptz NOT NULL DEFAULT now(),
  activated_at      timestamptz,
  expires_at        timestamptz NOT NULL,
  consumed_at       timestamptz,
  revoked_at        timestamptz,
  revoked_by        text NOT NULL DEFAULT '',
  revoke_reason     text NOT NULL DEFAULT '',
  audit_seq         bigint,
  UNIQUE (plan_id, revision),
  UNIQUE (plan_id, issued_by_user_id, idempotency_key),
  CHECK (issued_by_user_id <> requested_by),
  CHECK (expires_at > issued_at),
  CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
  CHECK ((status = 'consumed') = (consumed_at IS NOT NULL)),
  FOREIGN KEY (plan_id, revision) REFERENCES plan_decisions(plan_id, revision),
  FOREIGN KEY (bot_id, bot_version) REFERENCES bot_versions(bot_id, version)
);

CREATE INDEX execution_grants_status_exp ON execution_grants(status, expires_at);
CREATE INDEX execution_grants_bot_status ON execution_grants(bot_id, status);

CREATE TABLE execution_grant_uses (
  grant_id      uuid NOT NULL REFERENCES execution_grants(id),
  invocation_id text NOT NULL,
  task_id       uuid NOT NULL REFERENCES tasks(id),
  tool          text NOT NULL,
  used_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (grant_id, invocation_id)
);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS grant_id uuid UNIQUE REFERENCES execution_grants(id);
CREATE INDEX IF NOT EXISTS tasks_grant_id ON tasks(grant_id) WHERE grant_id IS NOT NULL;

CREATE FUNCTION protect_execution_grants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'execution grants cannot be deleted';
  END IF;
  IF OLD.plan_id <> NEW.plan_id OR OLD.revision <> NEW.revision OR OLD.digest <> NEW.digest OR
     OLD.bot_id <> NEW.bot_id OR OLD.bot_version <> NEW.bot_version OR
     OLD.requested_by <> NEW.requested_by OR OLD.issued_by_user_id <> NEW.issued_by_user_id OR
     OLD.step_allowlist <> NEW.step_allowlist OR OLD.target_scope <> NEW.target_scope OR
     OLD.max_executions <> NEW.max_executions OR OLD.idempotency_key <> NEW.idempotency_key OR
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

CREATE TRIGGER protect_execution_grants_trigger BEFORE UPDATE OR DELETE ON execution_grants
  FOR EACH ROW EXECUTE FUNCTION protect_execution_grants();
