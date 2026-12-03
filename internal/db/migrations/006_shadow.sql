-- No backfill: absence means the version predates shadow enforcement.
-- Each activation (including rollback) has its own evidence and review window.
CREATE TABLE shadow_periods (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bot_id uuid NOT NULL,
  version int NOT NULL,
  started_at timestamptz NOT NULL DEFAULT now(),
  ends_at timestamptz NOT NULL DEFAULT now() + interval '168 hours',
  superseded_at timestamptz,
  promoted_at timestamptz,
  promoted_by uuid REFERENCES users(id),
  FOREIGN KEY (bot_id, version) REFERENCES bot_versions(bot_id, version),
  CHECK (ends_at > started_at),
  CHECK ((promoted_at IS NULL) = (promoted_by IS NULL))
);
CREATE UNIQUE INDEX shadow_current ON shadow_periods(bot_id) WHERE superseded_at IS NULL;

ALTER TABLE tool_calls ADD COLUMN shadow_period_id uuid REFERENCES shadow_periods(id);
CREATE INDEX shadow_proposals ON tool_calls(shadow_period_id, created_at) WHERE shadow_period_id IS NOT NULL;

-- One immutable comparison per real gateway proposal, not one vote per reviewer.
CREATE TABLE shadow_observations (
  tool_call_id uuid PRIMARY KEY REFERENCES tool_calls(id),
  observer_id uuid NOT NULL REFERENCES users(id),
  observed_at timestamptz NOT NULL DEFAULT now(),
  actual_tool text NOT NULL,
  actual_args jsonb NOT NULL,
  evidence text NOT NULL,
  matched boolean NOT NULL
);
