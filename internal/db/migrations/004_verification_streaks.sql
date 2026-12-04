-- Consecutive verified change outcomes, isolated per executable version.
CREATE TABLE verification_streaks (
  bot_id uuid NOT NULL,
  version int NOT NULL,
  failures int NOT NULL CHECK (failures BETWEEN 0 AND 1),
  last_call uuid NOT NULL REFERENCES tool_calls(id),
  PRIMARY KEY(bot_id,version),
  FOREIGN KEY(bot_id,version) REFERENCES bot_versions(bot_id,version)
);
