-- P0 execution grant hardening:
--  * replay of an approval must carry the same grant options (canonical digest stored per decision);
--  * mutating tool steps are consumed at most once per grant, read-only uses are recorded but free;
--  * task creation claims its grant in one UPDATE ... RETURNING, so the grant->task FK is deferred
--    to commit (the task row is inserted right after the claim, inside the same transaction).

-- NULL = decision recorded before this migration (no options digest; replay falls back to legacy checks).
ALTER TABLE plan_decisions ADD COLUMN IF NOT EXISTS grant_options_digest text;

-- 'legacy' rows predate this migration and are neither counted as a step nor as read-only.
ALTER TABLE execution_grant_uses ADD COLUMN IF NOT EXISTS step_kind text NOT NULL DEFAULT 'legacy';
ALTER TABLE execution_grant_uses DROP CONSTRAINT IF EXISTS execution_grant_uses_step_kind_check;
ALTER TABLE execution_grant_uses ADD CONSTRAINT execution_grant_uses_step_kind_check
  CHECK (step_kind IN ('legacy', 'read', 'mutate'));
CREATE UNIQUE INDEX IF NOT EXISTS execution_grant_uses_mutate_once
  ON execution_grant_uses(grant_id, tool) WHERE step_kind = 'mutate';

ALTER TABLE execution_grants ALTER CONSTRAINT execution_grants_task_id_fkey DEFERRABLE INITIALLY DEFERRED;
