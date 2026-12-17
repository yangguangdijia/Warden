CREATE TABLE im_destinations (
  tenant_id text NOT NULL CHECK (btrim(tenant_id) <> ''),
  chat_id text NOT NULL CHECK (btrim(chat_id) <> ''),
  open_id text NOT NULL CHECK (btrim(open_id) <> ''),
  user_id uuid NOT NULL REFERENCES users(id),
  generation uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  enabled boolean NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, chat_id, open_id),
  FOREIGN KEY (tenant_id, open_id) REFERENCES im_bindings(tenant_id, open_id)
);

CREATE TABLE im_notification_intake (
  destination_generation uuid NOT NULL,
  binding_generation uuid NOT NULL,
  notification_id uuid NOT NULL REFERENCES notifications(id),
  plan_id uuid NOT NULL,
  revision integer NOT NULL,
  outbox_id uuid NOT NULL UNIQUE REFERENCES im_outbox(id),
  PRIMARY KEY (destination_generation, plan_id, revision),
  FOREIGN KEY (plan_id, revision) REFERENCES plan_revisions(plan_id, revision)
);
