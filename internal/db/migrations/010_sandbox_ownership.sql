CREATE TABLE sandbox_containers (
  container_uid       text PRIMARY KEY,
  engine_id           text NOT NULL,
  owner_daemon_id     text NOT NULL,
  docker_container_id text NOT NULL DEFAULT '',
  volume_name         text NOT NULL,
  image               text NOT NULL,
  state               text NOT NULL CHECK (state IN ('creating','pooled','claimed','destroying','destroyed')),
  sandbox_id          text UNIQUE,
  task_id             uuid,
  bot_id              uuid,
  limits              jsonb NOT NULL DEFAULT '{}'::jsonb,
  claimed_at          timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  destroyed_at        timestamptz,
  delete_retryable    boolean NOT NULL DEFAULT false,
  delete_audit        jsonb
);

CREATE INDEX sandbox_containers_engine_state ON sandbox_containers(engine_id, state, owner_daemon_id, image);
CREATE INDEX sandbox_containers_task ON sandbox_containers(task_id) WHERE task_id IS NOT NULL;
