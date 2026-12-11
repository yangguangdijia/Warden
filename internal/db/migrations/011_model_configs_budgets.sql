CREATE TABLE model_configs (
  version bigserial PRIMARY KEY,
  providers_json jsonb NOT NULL,
  created_by uuid REFERENCES users(id),
  note text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE task_model_snapshots (
  task_id uuid PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
  config_version bigint NOT NULL,
  providers_json jsonb NOT NULL,
  frozen_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE model_budgets (
  bot_id uuid NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
  month date NOT NULL CHECK (extract(day FROM month) = 1),
  limit_cny numeric(14,6) NOT NULL CHECK (limit_cny >= 0),
  spent_cny numeric(14,6) NOT NULL DEFAULT 0 CHECK (spent_cny >= 0),
  reserved_cny numeric(14,6) NOT NULL DEFAULT 0 CHECK (reserved_cny >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (bot_id, month)
);
CREATE TABLE model_budget_reservations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bot_id uuid NOT NULL,
  task_id uuid,
  month date NOT NULL,
  reserved_cny numeric(14,6) NOT NULL CHECK (reserved_cny >= 0),
  actual_cny numeric(14,6) CHECK (actual_cny >= 0),
  status text NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved','settled','released')),
  reason text NOT NULL DEFAULT '',
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '5 minutes'),
  created_at timestamptz NOT NULL DEFAULT now(),
  settled_at timestamptz,
  FOREIGN KEY (bot_id, month) REFERENCES model_budgets(bot_id, month) ON DELETE CASCADE,
  CHECK (expires_at >= created_at + interval '150 seconds'),
  CHECK ((status = 'settled') = (actual_cny IS NOT NULL)),
  CHECK ((status = 'reserved') = (settled_at IS NULL))
);
CREATE INDEX model_budget_reservations_active ON model_budget_reservations(bot_id, month, expires_at) WHERE status = 'reserved';
