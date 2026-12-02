-- Warden M0 schema. See docs/architecture.md section "数据模型".

CREATE TABLE users (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username      text NOT NULL UNIQUE,
  display_name  text NOT NULL,
  email         text NOT NULL DEFAULT '',
  password_hash text NOT NULL DEFAULT '',
  team          text NOT NULL DEFAULT '',
  roles         text[] NOT NULL DEFAULT '{}',
  scopes        jsonb NOT NULL DEFAULT '{}',
  disabled      boolean NOT NULL DEFAULT false,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_sessions (
  token_hash text PRIMARY KEY,
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL
);

CREATE TABLE api_tokens (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name         text NOT NULL,
  token_hash   text NOT NULL UNIQUE,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  expires_at   timestamptz
);

CREATE TABLE roles (
  name        text PRIMARY KEY,
  title       text NOT NULL,
  description text NOT NULL,
  version     text NOT NULL,
  spec        jsonb NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE bot_applications (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  applicant  uuid NOT NULL REFERENCES users(id),
  status     text NOT NULL,
  form       jsonb NOT NULL,
  draft      jsonb NOT NULL,
  bot_id     uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE bots (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name            text NOT NULL UNIQUE,
  display_name    text NOT NULL,
  description     text NOT NULL DEFAULT '',
  owner_id        uuid NOT NULL REFERENCES users(id),
  team            text NOT NULL DEFAULT '',
  role            text NOT NULL REFERENCES roles(name),
  status          text NOT NULL,
  trust_level     int  NOT NULL DEFAULT 1,
  current_version int  NOT NULL DEFAULT 0,
  application_id  uuid REFERENCES bot_applications(id),
  expires_at      timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE charters (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bot_id     uuid NOT NULL REFERENCES bots(id),
  version    int  NOT NULL,
  yaml       text NOT NULL,
  spec       jsonb NOT NULL,
  digest     text NOT NULL,
  created_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (bot_id, version)
);

CREATE TABLE bot_versions (
  bot_id      uuid NOT NULL REFERENCES bots(id),
  version     int  NOT NULL,
  charter_id  uuid NOT NULL REFERENCES charters(id),
  prompt      text NOT NULL,
  change_note text NOT NULL DEFAULT '',
  major       boolean NOT NULL DEFAULT false,
  status      text NOT NULL,
  created_by  uuid REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  approved_at timestamptz,
  PRIMARY KEY (bot_id, version)
);

CREATE TABLE trust_changes (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bot_id     uuid NOT NULL REFERENCES bots(id),
  from_level int  NOT NULL,
  to_level   int  NOT NULL,
  reason     text NOT NULL,
  actor      text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE conversations (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bot_id     uuid NOT NULL REFERENCES bots(id),
  user_id    uuid NOT NULL REFERENCES users(id),
  title      text NOT NULL,
  channel    text NOT NULL DEFAULT 'web',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tasks (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bot_id          uuid NOT NULL REFERENCES bots(id),
  bot_version     int  NOT NULL,
  conversation_id uuid REFERENCES conversations(id),
  requested_by    uuid NOT NULL REFERENCES users(id),
  source          text NOT NULL,
  title           text NOT NULL,
  input           text NOT NULL,
  status          text NOT NULL,
  control         text NOT NULL DEFAULT '',
  plan            jsonb,
  notes           jsonb NOT NULL DEFAULT '{}',
  result          jsonb,
  confidence      real,
  model_tier      text NOT NULL DEFAULT 'medium',
  lease_owner     text NOT NULL DEFAULT '',
  lease_until     timestamptz,
  error           text NOT NULL DEFAULT '',
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  started_at      timestamptz,
  finished_at     timestamptz
);
CREATE INDEX tasks_status ON tasks(status);
CREATE INDEX tasks_bot ON tasks(bot_id, created_at DESC);

CREATE TABLE messages (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  conversation_id uuid NOT NULL REFERENCES conversations(id),
  role            text NOT NULL,
  content         text NOT NULL,
  task_id         uuid REFERENCES tasks(id),
  evidence        jsonb NOT NULL DEFAULT '[]',
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX messages_conv ON messages(conversation_id, created_at);

CREATE TABLE task_steps (
  task_id     uuid NOT NULL REFERENCES tasks(id),
  idx         int  NOT NULL,
  title       text NOT NULL,
  objective   text NOT NULL,
  tools       text[] NOT NULL,
  criteria    jsonb NOT NULL,
  status      text NOT NULL,
  attempts    int  NOT NULL DEFAULT 0,
  transcript  jsonb NOT NULL DEFAULT '[]',
  summary     text NOT NULL DEFAULT '',
  verified    boolean NOT NULL DEFAULT false,
  started_at  timestamptz,
  finished_at timestamptz,
  PRIMARY KEY (task_id, idx)
);

CREATE TABLE task_events (
  seq      bigserial PRIMARY KEY,
  task_id  uuid NOT NULL REFERENCES tasks(id),
  at       timestamptz NOT NULL DEFAULT now(),
  kind     text NOT NULL,
  step_idx int,
  data     jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX task_events_task ON task_events(task_id, seq);

CREATE TABLE approvals (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind         text NOT NULL,
  target_id    uuid NOT NULL,
  bot_id       uuid,
  task_id      uuid,
  title        text NOT NULL,
  summary      jsonb NOT NULL,
  digest       text NOT NULL,
  required     text[] NOT NULL,
  decisions    jsonb NOT NULL DEFAULT '[]',
  status       text NOT NULL,
  requested_by text NOT NULL,
  expires_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  decided_at   timestamptz
);
CREATE INDEX approvals_status ON approvals(status, created_at DESC);
CREATE UNIQUE INDEX approvals_pending_digest ON approvals(task_id, digest) WHERE status='pending';

CREATE TABLE tool_calls (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  task_id     uuid NOT NULL REFERENCES tasks(id),
  step_idx    int  NOT NULL,
  bot_id      uuid NOT NULL REFERENCES bots(id),
  tool        text NOT NULL,
  args        jsonb NOT NULL,
  risk        text NOT NULL,
  decision    text NOT NULL,
  status      text NOT NULL,
  dry_run     boolean NOT NULL DEFAULT false,
  result      jsonb,
  error       jsonb,
  approval_id uuid REFERENCES approvals(id),
  sandbox_id  text,
  duration_ms int NOT NULL DEFAULT 0,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX tool_calls_task ON tool_calls(task_id, created_at);

CREATE TABLE sandboxes (
  id             text PRIMARY KEY,
  task_id        uuid NOT NULL REFERENCES tasks(id),
  bot_id         uuid NOT NULL REFERENCES bots(id),
  level          text NOT NULL,
  image          text NOT NULL,
  status         text NOT NULL,
  limits         jsonb NOT NULL,
  files          jsonb NOT NULL DEFAULT '[]',
  destroy_reason text NOT NULL DEFAULT '',
  created_at     timestamptz NOT NULL DEFAULT now(),
  destroyed_at   timestamptz
);

CREATE TABLE sandbox_sessions (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  sandbox_id  text NOT NULL REFERENCES sandboxes(id),
  task_id     uuid NOT NULL REFERENCES tasks(id),
  actor       text NOT NULL,
  command     text NOT NULL,
  exit_code   int  NOT NULL,
  duration_ms int  NOT NULL,
  recording   text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE skills (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  role       text NOT NULL,
  name       text NOT NULL,
  kind       text NOT NULL,
  spec       jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (role, name)
);

CREATE TABLE skill_runs (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  skill_id   uuid NOT NULL REFERENCES skills(id),
  task_id    uuid REFERENCES tasks(id),
  ok         boolean NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE eval_suites (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  role       text NOT NULL REFERENCES roles(name),
  name       text NOT NULL,
  cases      jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (role, name)
);

CREATE TABLE eval_runs (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  suite_id   uuid NOT NULL REFERENCES eval_suites(id),
  bot_id     uuid REFERENCES bots(id),
  version    int,
  score      real NOT NULL,
  results    jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE usage_ledger (
  id              bigserial PRIMARY KEY,
  at              timestamptz NOT NULL DEFAULT now(),
  bot_id          uuid,
  task_id         uuid,
  kind            text NOT NULL,
  provider        text NOT NULL DEFAULT '',
  model           text NOT NULL DEFAULT '',
  tier            text NOT NULL DEFAULT '',
  purpose         text NOT NULL DEFAULT '',
  tokens_in       int NOT NULL DEFAULT 0,
  tokens_out      int NOT NULL DEFAULT 0,
  cached          boolean NOT NULL DEFAULT false,
  ok              boolean NOT NULL DEFAULT true,
  latency_ms      int NOT NULL DEFAULT 0,
  sandbox_seconds real NOT NULL DEFAULT 0,
  cost_cny        numeric(14,6) NOT NULL DEFAULT 0
);
CREATE INDEX usage_bot_at ON usage_ledger(bot_id, at);

CREATE TABLE estops (
  scope      text NOT NULL,
  target     text NOT NULL,
  active     boolean NOT NULL,
  reason     text NOT NULL DEFAULT '',
  actor      text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (scope, target)
);

CREATE TABLE connections (
  name       text PRIMARY KEY,
  kind       text NOT NULL,
  endpoint   text NOT NULL,
  config     jsonb NOT NULL DEFAULT '{}',
  secret     bytea,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE credential_leases (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  task_id    uuid NOT NULL,
  bot_id     uuid NOT NULL,
  connection text NOT NULL REFERENCES connections(name),
  scope      jsonb NOT NULL,
  issued_at  timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);
CREATE INDEX leases_task ON credential_leases(task_id);

CREATE TABLE audit_log (
  seq          bigint PRIMARY KEY,
  at           timestamptz NOT NULL,
  actor        text NOT NULL,
  on_behalf_of text NOT NULL DEFAULT '',
  approved_by  text NOT NULL DEFAULT '',
  action       text NOT NULL,
  target       text NOT NULL DEFAULT '',
  detail       jsonb NOT NULL DEFAULT '{}',
  prev_hash    text NOT NULL,
  hash         text NOT NULL
);

CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
