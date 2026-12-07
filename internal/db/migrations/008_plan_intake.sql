CREATE TABLE plan_requests (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  plan_id            uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  requested_by       uuid NOT NULL REFERENCES users(id),
  bot_id             uuid NOT NULL REFERENCES bots(id),
  team               text NOT NULL,
  current_revision   integer NOT NULL CHECK (current_revision > 0),
  idempotency_key    text NOT NULL,
  submission_digest  text NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (requested_by, idempotency_key),
  UNIQUE (plan_id, bot_id, requested_by)
);

CREATE TABLE plan_revisions (
  plan_id         uuid NOT NULL,
  revision        integer NOT NULL CHECK (revision > 0),
  bot_id          uuid NOT NULL,
  bot_version     integer NOT NULL,
  requested_by    uuid NOT NULL,
  reviewer_id     uuid REFERENCES users(id),
  intake_status   text NOT NULL CHECK (intake_status IN ('pending_review', 'needs_clarification', 'awaiting_reviewer')),
  draft           jsonb NOT NULL,
  digest          text NOT NULL,
  expires_at      timestamptz NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (plan_id, revision),
  UNIQUE (plan_id, revision, reviewer_id),
  CHECK (reviewer_id IS NULL OR reviewer_id <> requested_by),
  CHECK ((intake_status = 'pending_review') = (reviewer_id IS NOT NULL)),
  FOREIGN KEY (plan_id, bot_id, requested_by) REFERENCES plan_requests(plan_id, bot_id, requested_by),
  FOREIGN KEY (bot_id, bot_version) REFERENCES bot_versions(bot_id, version)
);

ALTER TABLE plan_requests ADD FOREIGN KEY (plan_id, current_revision)
  REFERENCES plan_revisions(plan_id, revision) DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE plan_decisions (
  plan_id          uuid NOT NULL,
  revision         integer NOT NULL,
  reviewer_id      uuid NOT NULL REFERENCES users(id),
  idempotency_key  text NOT NULL,
  decision         text NOT NULL CHECK (decision IN ('return', 'reject')),
  reason           text NOT NULL,
  decided_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (plan_id, revision),
  UNIQUE (plan_id, reviewer_id, idempotency_key),
  FOREIGN KEY (plan_id, revision, reviewer_id) REFERENCES plan_revisions(plan_id, revision, reviewer_id)
);

CREATE FUNCTION protect_plan_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'plan history is append-only';
END;
$$;
CREATE TRIGGER protect_plan_revisions BEFORE UPDATE OR DELETE ON plan_revisions
  FOR EACH ROW EXECUTE FUNCTION protect_plan_history();
CREATE TRIGGER protect_plan_decisions BEFORE UPDATE OR DELETE ON plan_decisions
  FOR EACH ROW EXECUTE FUNCTION protect_plan_history();
