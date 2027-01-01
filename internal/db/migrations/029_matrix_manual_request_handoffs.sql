CREATE TABLE matrix_bridge_manual_handoffs (
  tenant_id text NOT NULL,
  subject_id text NOT NULL,
  request_id text NOT NULL,
  attempt_id text NOT NULL UNIQUE,
  started_at timestamptz NOT NULL DEFAULT now(),
  confirmed_at timestamptz,
  PRIMARY KEY (tenant_id, subject_id, request_id),
  FOREIGN KEY (tenant_id, subject_id, request_id)
    REFERENCES matrix_bridge_manual_requests(tenant_id, subject_id, request_id),
  CHECK (attempt_id <> request_id)
);
