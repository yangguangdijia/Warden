-- Runtime visibility for task details (live stream).
--  * every task_events insert notifies channel warden_task_events with the task id, so any API
--    instance streaming that task wakes immediately; the stream also re-reads the table on a
--    short interval, so a missed notification (listener reconnecting, other instance) only
--    adds latency and never loses an event (Last-Event-ID = task_events.seq).
CREATE OR REPLACE FUNCTION notify_task_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('warden_task_events', NEW.task_id::text);
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS notify_task_event_trigger ON task_events;
CREATE TRIGGER notify_task_event_trigger AFTER INSERT ON task_events
  FOR EACH ROW EXECUTE FUNCTION notify_task_event();

-- Human interventions (补充信息 / 单步重试 / 跳过只读步骤 / 取消只读调用) are recorded as task
-- events and audit entries; this index serves the "since when are we waiting" lookup.
CREATE INDEX IF NOT EXISTS task_events_task_kind ON task_events(task_id, kind, seq DESC);
