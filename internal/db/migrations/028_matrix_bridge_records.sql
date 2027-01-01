CREATE TABLE matrix_bridge_actions (
  tenant_id text NOT NULL,
  action_id text NOT NULL,
  scope_id text NOT NULL,
  target_ref text NOT NULL,
  target_version text NOT NULL,
  operation_ref text NOT NULL,
  approval_version text NOT NULL,
  PRIMARY KEY (tenant_id, action_id)
);

CREATE TABLE matrix_bridge_receipts (
  tenant_id text NOT NULL,
  attempt_id text NOT NULL,
  action_id text NOT NULL,
  delivery_seq bigint NOT NULL REFERENCES task_events(seq),
  external_state text NOT NULL CHECK (external_state = 'pending_verification'),
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, attempt_id),
  FOREIGN KEY (tenant_id, action_id) REFERENCES matrix_bridge_actions(tenant_id, action_id),
  CHECK (attempt_id <> action_id)
);

CREATE TABLE matrix_bridge_manual_requests (
  tenant_id text NOT NULL,
  subject_id text NOT NULL,
  request_id text NOT NULL,
  payload jsonb NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, subject_id, request_id)
);
