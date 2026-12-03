-- Warden P1: task networks, delegation ceilings, resource locks, watcher, notifications.

CREATE TABLE missions (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title        text NOT NULL,
  input        text NOT NULL,
  requested_by uuid NOT NULL REFERENCES users(id),
  source       text NOT NULL,                    -- web | mcp | delegation
  status       text NOT NULL DEFAULT 'running',  -- running | completed | needs_human | failed | stopped | cancelled
  summary      jsonb NOT NULL DEFAULT '[]',
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);
CREATE INDEX missions_requester ON missions(requested_by, created_at DESC);
CREATE INDEX missions_running ON missions(created_at) WHERE status = 'running';

ALTER TABLE tasks
  ADD COLUMN mission_id   uuid REFERENCES missions(id),
  ADD COLUMN depends_on   uuid[] NOT NULL DEFAULT '{}',
  ADD COLUMN delegated_by uuid REFERENCES tasks(id),
  ADD COLUMN depth        int NOT NULL DEFAULT 0 CHECK (depth BETWEEN 0 AND 1),
  ADD COLUMN trust_cap    int CHECK (trust_cap BETWEEN 0 AND 4),
  ADD COLUMN scope_cap    jsonb,
  ADD COLUMN context      jsonb NOT NULL DEFAULT '[]',
  ADD COLUMN intent_input text;                  -- 识别变更意图用的可信文本；NULL 表示使用 input
CREATE INDEX tasks_mission ON tasks(mission_id);
CREATE INDEX tasks_delegated_by ON tasks(delegated_by);
CREATE INDEX tasks_blocked ON tasks(created_at) WHERE status = 'blocked';

CREATE TABLE resource_locks (
  resource    text PRIMARY KEY,
  task_id     uuid NOT NULL,
  holder      text NOT NULL,
  acquired_at timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL
);
CREATE INDEX resource_locks_task ON resource_locks(task_id);

CREATE TABLE watches (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name          text NOT NULL UNIQUE,
  owner_id      uuid NOT NULL REFERENCES users(id),
  bot_id        uuid NOT NULL REFERENCES bots(id),
  enabled       boolean NOT NULL DEFAULT true,
  source        text NOT NULL,                   -- alertmanager | webhook
  token_hash    text NOT NULL,
  match         jsonb NOT NULL DEFAULT '{}',
  action        text NOT NULL,                   -- ignore | digest | notify | task
  template      text NOT NULL DEFAULT '',
  max_level     int NOT NULL DEFAULT 1,
  dedup_seconds int NOT NULL DEFAULT 1800,
  max_per_hour  int NOT NULL DEFAULT 6,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE signals (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  watch_id     uuid NOT NULL REFERENCES watches(id),
  external_id  text NOT NULL,
  fingerprint  text NOT NULL,
  severity     text NOT NULL DEFAULT '',
  title        text NOT NULL DEFAULT '',
  labels       jsonb NOT NULL DEFAULT '{}',
  body         text NOT NULL DEFAULT '',
  status       text NOT NULL,   -- received | ignored | resolved | deduplicated | rate_limited | digested | notified | dispatched
  reason       text NOT NULL DEFAULT '',
  task_id      uuid REFERENCES tasks(id),
  duplicate_of uuid REFERENCES signals(id),
  occurrences  int NOT NULL DEFAULT 1,
  received_at  timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (watch_id, external_id)
);
CREATE INDEX signals_fingerprint ON signals(watch_id, fingerprint, received_at DESC);
CREATE INDEX signals_received ON signals(received_at DESC);

ALTER TABLE tasks ADD COLUMN signal_id uuid REFERENCES signals(id);

CREATE TABLE notifications (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES users(id),
  kind       text NOT NULL,                      -- signal | mission | task
  title      text NOT NULL,
  body       text NOT NULL DEFAULT '',
  link       text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  read_at    timestamptz
);
CREATE INDEX notifications_user ON notifications(user_id, created_at DESC);
