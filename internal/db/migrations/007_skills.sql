-- Bot-scoped learned workflows are distinct from the role-template skills catalog.
CREATE TABLE learned_skills (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bot_id uuid NOT NULL REFERENCES bots(id),
  name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{1,39}$'),
  active_version integer,
  UNIQUE(bot_id, name)
);
CREATE TABLE learned_skill_versions (
  skill_id uuid NOT NULL REFERENCES learned_skills(id),
  version integer NOT NULL CHECK (version > 0),
  bot_version integer NOT NULL,
  workflow jsonb NOT NULL,
  evaluation jsonb NOT NULL,
  digest text NOT NULL,
  status text NOT NULL CHECK (status IN ('pending','approved','rejected')),
  proposer uuid NOT NULL REFERENCES users(id),
  reviewer uuid REFERENCES users(id),
  reason text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  reviewed_at timestamptz,
  PRIMARY KEY(skill_id, version),
  CHECK ((status='pending') = (reviewer IS NULL)),
  CHECK (reviewer IS NULL OR reviewer <> proposer)
);
CREATE UNIQUE INDEX learned_skill_pending ON learned_skill_versions(skill_id) WHERE status='pending';
ALTER TABLE learned_skills ADD FOREIGN KEY(id, active_version) REFERENCES learned_skill_versions(skill_id, version);
CREATE TABLE learned_skill_dispatches (
  task_id uuid PRIMARY KEY REFERENCES tasks(id),
  skill_id uuid NOT NULL,
  version integer NOT NULL,
  requested_by uuid NOT NULL REFERENCES users(id),
  request_key text NOT NULL,
  params jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY(skill_id,version) REFERENCES learned_skill_versions(skill_id,version),
  UNIQUE(skill_id,requested_by,request_key)
);
CREATE INDEX learned_skill_dispatch_history ON learned_skill_dispatches(skill_id,version,created_at DESC);
