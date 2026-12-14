-- Built-in account lifecycle: first-run admin, forced password change,
-- disable/enable and credential revocation.
ALTER TABLE users
  ADD COLUMN must_change_password boolean NOT NULL DEFAULT false,
  ADD COLUMN password_changed_at timestamptz,
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN last_login_at timestamptz;

ALTER TABLE user_sessions
  ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE api_tokens
  ADD COLUMN revoked_at timestamptz;

CREATE INDEX user_sessions_user_idx ON user_sessions(user_id);
CREATE INDEX api_tokens_user_idx ON api_tokens(user_id);
