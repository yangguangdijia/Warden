-- 020 需求下发（评审报告 C1/C4/C7）
-- 1) 需求元数据：当前修订的优先级与截止时间冗余到 plan_requests 便于看板/待办排序；来源（web/im/周期任务/值守）。
ALTER TABLE plan_requests
  ADD COLUMN priority text NOT NULL DEFAULT 'normal' CHECK (priority IN ('low','normal','high','urgent')),
  ADD COLUMN due_at timestamptz,
  ADD COLUMN source jsonb NOT NULL DEFAULT '{}';
CREATE INDEX plan_requests_requester_idx ON plan_requests (requested_by, created_at DESC);

-- 2) 需求附件：只追加，按 (方案, 内容 SHA-256) 去重；原文仅存库，所有读取路径与模型输入均为脱敏后的文本。
CREATE TABLE plan_attachments (
  plan_id     uuid NOT NULL REFERENCES plan_requests(plan_id),
  sha256      text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  name        text NOT NULL CHECK (name <> '' AND length(name) <= 128),
  mime        text NOT NULL,
  size        integer NOT NULL CHECK (size > 0 AND size <= 1048576),
  content     bytea NOT NULL,
  uploaded_by uuid NOT NULL REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (plan_id, sha256)
);
CREATE OR REPLACE FUNCTION plan_attachments_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'plan_attachments is append-only'; END $$;
CREATE TRIGGER plan_attachments_no_update BEFORE UPDATE OR DELETE ON plan_attachments
  FOR EACH ROW EXECUTE FUNCTION plan_attachments_immutable();

-- 3) IM 需求草稿：只保存描述，不含授权；仅本人登录 Web 后可读取并补全提交，24 小时有效，提交时一次性消费。
CREATE TABLE request_drafts (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES users(id),
  input       text NOT NULL CHECK (input <> ''),
  source      jsonb NOT NULL DEFAULT '{}',
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL DEFAULT now() + interval '24 hours',
  consumed_at timestamptz,
  plan_id     uuid REFERENCES plan_requests(plan_id)
);
CREATE INDEX request_drafts_user_idx ON request_drafts (user_id, created_at DESC);

-- 4) 周期任务 / 值守规则到点改为生成需求，记录最近一次生成的方案。
ALTER TABLE schedules ADD COLUMN last_plan uuid REFERENCES plan_requests(plan_id);
ALTER TABLE signals ADD COLUMN plan_id uuid REFERENCES plan_requests(plan_id);
