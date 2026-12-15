-- Sandboxes whose workspace volume failed identity verification at claim time
-- are quarantined: their runtime resources are kept for forensics until an
-- administrator purges them.
ALTER TABLE sandbox_containers DROP CONSTRAINT sandbox_containers_state_check;
ALTER TABLE sandbox_containers ADD CONSTRAINT sandbox_containers_state_check CHECK (state IN ('creating','pooled','claimed','destroying','destroyed','quarantined'));
ALTER TABLE sandbox_containers ADD COLUMN quarantine_reason text NOT NULL DEFAULT '';
ALTER TABLE sandbox_containers ADD COLUMN quarantined_at timestamptz;
