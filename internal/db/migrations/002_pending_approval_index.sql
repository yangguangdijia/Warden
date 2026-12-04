CREATE UNIQUE INDEX IF NOT EXISTS approvals_pending_digest
  ON approvals(task_id, digest)
  WHERE status = 'pending';
