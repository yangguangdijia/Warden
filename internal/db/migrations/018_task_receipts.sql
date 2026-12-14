-- Transactional outbox for terminal task receipts. tasks.Delivery writes one row in
-- the same transaction as the run.delivery event; background deliverers claim rows
-- with SKIP LOCKED and fan them out to in-app notifications and approved IM chats.
CREATE TABLE task_receipts (
  task_id uuid PRIMARY KEY REFERENCES tasks(id),
  terminal_status text NOT NULL CHECK (terminal_status IN ('completed','failed','stopped','cancelled','needs_human')),
  trace_id text NOT NULL DEFAULT '',
  state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','delivered','failed')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  CHECK ((state = 'delivered') = (delivered_at IS NOT NULL))
);
CREATE INDEX task_receipts_due ON task_receipts(next_attempt_at, task_id) WHERE state = 'pending';

-- One IM receipt per approved destination generation and task. Reapproving a
-- destination rotates its generation, so queued cards for the old approval stay dead.
CREATE TABLE im_task_receipts (
  destination_generation uuid NOT NULL,
  binding_generation uuid NOT NULL,
  task_id uuid NOT NULL REFERENCES tasks(id),
  outbox_id uuid NOT NULL UNIQUE REFERENCES im_outbox(id),
  PRIMARY KEY (destination_generation, task_id)
);

-- 'withdrawn' marks a claimed message that was provably never handed to the provider
-- because its authorization lapsed before the send.
ALTER TABLE im_outbox DROP CONSTRAINT im_outbox_state_check;
ALTER TABLE im_outbox ADD CONSTRAINT im_outbox_state_check CHECK (state IN ('draft','pending','uncertain','sent','withdrawn'));
