-- n5/plan：先规划后审批。
-- 1) 每个待审修订可要求在评审前先跑一次只读规划；
-- 2) 规划尝试（含专用短时只读规划授权）与产出的执行计划；
-- 3) 规划期只读调用与预演记录（只追加）；
-- 4) 规划期凭据租约可绑定规划尝试而非任务。

ALTER TABLE plan_revisions ADD COLUMN IF NOT EXISTS planning_required boolean NOT NULL DEFAULT false;

CREATE TABLE plan_planning_runs (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  plan_id          uuid NOT NULL,
  revision         integer NOT NULL,
  attempt          integer NOT NULL CHECK (attempt > 0),
  requested_actor  text NOT NULL,
  status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'ready', 'failed')),
  -- 规划授权：只读工具、可预演的变更工具、目标范围、到期时间（短时）。
  bot_id           uuid REFERENCES bots(id),
  bot_version      integer,
  read_tools       text[] NOT NULL DEFAULT '{}',
  preview_tools    text[] NOT NULL DEFAULT '{}',
  target_scope     jsonb,
  expires_at       timestamptz,
  lease_owner      text NOT NULL DEFAULT '',
  lease_until      timestamptz,
  plan             jsonb,
  plan_digest      text,
  combined_digest  text,
  error            text NOT NULL DEFAULT '',
  created_at       timestamptz NOT NULL DEFAULT clock_timestamp(),
  started_at       timestamptz,
  finished_at      timestamptz,
  UNIQUE (plan_id, revision, attempt),
  FOREIGN KEY (plan_id, revision) REFERENCES plan_revisions(plan_id, revision),
  CHECK ((status = 'ready') = (plan IS NOT NULL AND plan_digest IS NOT NULL AND combined_digest IS NOT NULL)),
  CHECK (status = 'pending' OR (bot_id IS NOT NULL AND expires_at IS NOT NULL AND target_scope IS NOT NULL))
);
CREATE INDEX plan_planning_runs_pending ON plan_planning_runs(created_at) WHERE status IN ('pending', 'running');
CREATE UNIQUE INDEX plan_planning_runs_combined ON plan_planning_runs(plan_id, revision, combined_digest) WHERE combined_digest IS NOT NULL;

-- 已结束的规划尝试不可修改；任何尝试都不可删除。
CREATE FUNCTION protect_planning_runs() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'planning runs are append-only';
  END IF;
  IF OLD.status IN ('ready', 'failed') THEN
    RAISE EXCEPTION 'finished planning run is immutable';
  END IF;
  IF NEW.id <> OLD.id OR NEW.plan_id <> OLD.plan_id OR NEW.revision <> OLD.revision OR NEW.attempt <> OLD.attempt THEN
    RAISE EXCEPTION 'planning run identity is immutable';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER protect_planning_runs BEFORE UPDATE OR DELETE ON plan_planning_runs
  FOR EACH ROW EXECUTE FUNCTION protect_planning_runs();

CREATE TABLE plan_planning_calls (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  run_id      uuid NOT NULL REFERENCES plan_planning_runs(id),
  tool        text NOT NULL,
  args        jsonb NOT NULL DEFAULT '{}',
  kind        text NOT NULL CHECK (kind IN ('read', 'preview')),
  status      text NOT NULL,
  result      jsonb,
  error       text NOT NULL DEFAULT '',
  duration_ms integer NOT NULL DEFAULT 0,
  created_at  timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX plan_planning_calls_run ON plan_planning_calls(run_id, created_at);
CREATE TRIGGER protect_planning_calls BEFORE UPDATE OR DELETE ON plan_planning_calls
  FOR EACH ROW EXECUTE FUNCTION protect_plan_history();

ALTER TABLE credential_leases ADD COLUMN IF NOT EXISTS planning_run_id uuid REFERENCES plan_planning_runs(id);
ALTER TABLE credential_leases ALTER COLUMN task_id DROP NOT NULL;
ALTER TABLE credential_leases ADD CONSTRAINT credential_leases_owner_check CHECK ((task_id IS NULL) <> (planning_run_id IS NULL));
