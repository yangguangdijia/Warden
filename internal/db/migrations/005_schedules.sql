CREATE TABLE schedules (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), owner_id uuid NOT NULL REFERENCES users(id),
 bot_id uuid NOT NULL REFERENCES bots(id), instruction text NOT NULL,
 minutes integer NOT NULL CHECK (minutes BETWEEN 5 AND 10080), enabled boolean NOT NULL DEFAULT true,
 next_at timestamptz NOT NULL, last_task uuid REFERENCES tasks(id), last_reason text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX schedules_due ON schedules(next_at,id) WHERE enabled;
CREATE INDEX schedules_owner ON schedules(owner_id,created_at DESC);
