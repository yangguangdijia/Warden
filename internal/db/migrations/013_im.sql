CREATE TABLE im_bindings (
  tenant_id text NOT NULL CHECK (tenant_id <> ''),
  open_id text NOT NULL CHECK (open_id <> ''),
  user_id uuid NOT NULL REFERENCES users(id),
  generation uuid NOT NULL DEFAULT gen_random_uuid(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, open_id)
);

CREATE TABLE im_inbound (
  tenant_id text NOT NULL CHECK (tenant_id <> ''),
  event_id text NOT NULL CHECK (event_id <> ''),
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, event_id)
);

CREATE TABLE im_outbox (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id text NOT NULL CHECK (tenant_id <> ''),
  dedup_key text NOT NULL CHECK (dedup_key <> ''),
  chat_id text NOT NULL CHECK (chat_id <> ''),
  payload jsonb NOT NULL,
  state text NOT NULL DEFAULT 'pending' CHECK (state IN ('draft','pending','uncertain','sent')),
  message_id text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, dedup_key),
  CHECK ((state = 'sent') = (message_id IS NOT NULL)),
  CHECK (message_id IS NULL OR message_id <> '')
);
CREATE INDEX im_outbox_pending ON im_outbox(created_at, id) WHERE state='pending';

CREATE TABLE im_nonces (
  nonce_hash bytea PRIMARY KEY CHECK (octet_length(nonce_hash)=32),
  binding_generation uuid NOT NULL,
  tenant_id text NOT NULL CHECK (tenant_id <> ''),
  open_id text NOT NULL CHECK (open_id <> ''),
  chat_id text NOT NULL CHECK (chat_id <> ''),
  outbox_id uuid NOT NULL REFERENCES im_outbox(id),
  message_id text CHECK (message_id IS NULL OR message_id <> ''),
  user_id uuid NOT NULL REFERENCES users(id),
  plan_id uuid NOT NULL,
  revision integer NOT NULL CHECK (revision > 0),
  action text NOT NULL CHECK (action = 'open_web'),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  FOREIGN KEY (plan_id, revision) REFERENCES plan_revisions(plan_id, revision)
);
