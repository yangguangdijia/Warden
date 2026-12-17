-- 022: 评审人重做（评审策略、审批组、代理、多人批准、超时提醒/升级）与通知渠道。

-- 1) 审批组：同一团队内的一组可审批人。
CREATE TABLE approval_groups (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
  team        text NOT NULL CHECK (team <> ''),
  created_by  uuid REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (team, name)
);

CREATE TABLE approval_group_members (
  group_id  uuid NOT NULL REFERENCES approval_groups(id) ON DELETE CASCADE,
  user_id   uuid NOT NULL REFERENCES users(id),
  added_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (group_id, user_id)
);

-- 2) Bot 评审策略。没有行时按默认：负责人、1 人、高风险不额外要求安全、4 小时提醒、24 小时升级。
CREATE TABLE bot_review_policies (
  bot_id                 uuid PRIMARY KEY REFERENCES bots(id),
  reviewer_source        text NOT NULL DEFAULT 'owner' CHECK (reviewer_source IN ('owner', 'lead', 'group')),
  group_id               uuid REFERENCES approval_groups(id),
  required_approvals     integer NOT NULL DEFAULT 1 CHECK (required_approvals BETWEEN 1 AND 2),
  high_risk_security     boolean NOT NULL DEFAULT false,
  remind_after_hours     integer NOT NULL DEFAULT 4 CHECK (remind_after_hours BETWEEN 1 AND 168),
  escalate_after_hours   integer NOT NULL DEFAULT 24 CHECK (escalate_after_hours BETWEEN 1 AND 168),
  updated_by             uuid REFERENCES users(id),
  updated_at             timestamptz NOT NULL DEFAULT now(),
  CHECK ((reviewer_source = 'group') = (group_id IS NOT NULL)),
  CHECK (escalate_after_hours > remind_after_hours)
);

-- 3) 审批代理：时间段内由代理人代为审批。
CREATE TABLE review_delegations (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid NOT NULL REFERENCES users(id),
  delegate_id  uuid NOT NULL REFERENCES users(id),
  starts_at    timestamptz NOT NULL,
  ends_at      timestamptz NOT NULL,
  reason       text NOT NULL DEFAULT '' CHECK (char_length(reason) <= 200),
  created_at   timestamptz NOT NULL DEFAULT now(),
  revoked_at   timestamptz,
  CHECK (user_id <> delegate_id),
  CHECK (ends_at > starts_at)
);
CREATE INDEX review_delegations_active ON review_delegations(user_id, delegate_id) WHERE revoked_at IS NULL;

-- 4) 每个修订的评审要求与提醒/升级进度（可变：只记提醒时间，历史本身仍在只追加表里）。
CREATE TABLE plan_review_meta (
  plan_id               uuid NOT NULL,
  revision              integer NOT NULL,
  reviewer_source       text NOT NULL,
  fallback              text NOT NULL DEFAULT '',
  note                  text NOT NULL DEFAULT '',
  required_approvals    integer NOT NULL CHECK (required_approvals BETWEEN 1 AND 2),
  high_risk             boolean NOT NULL DEFAULT false,
  security_required     boolean NOT NULL DEFAULT false,
  remind_after_hours    integer NOT NULL,
  escalate_after_hours  integer NOT NULL,
  reminded_at           timestamptz,
  escalated_at          timestamptz,
  PRIMARY KEY (plan_id, revision),
  FOREIGN KEY (plan_id, revision) REFERENCES plan_revisions(plan_id, revision)
);

-- 5) 修订的评审人集合（可因代理、禁用、升级而增减；撤销只打标记）。
CREATE TABLE plan_review_assignments (
  plan_id        uuid NOT NULL,
  revision       integer NOT NULL,
  reviewer_id    uuid NOT NULL REFERENCES users(id),
  source         text NOT NULL CHECK (source IN ('owner', 'lead', 'group', 'admin', 'security', 'escalated', 'reassigned')),
  assigned_at    timestamptz NOT NULL DEFAULT now(),
  revoked_at     timestamptz,
  revoke_reason  text NOT NULL DEFAULT '',
  PRIMARY KEY (plan_id, revision, reviewer_id),
  FOREIGN KEY (plan_id, revision) REFERENCES plan_revisions(plan_id, revision)
);
CREATE INDEX plan_review_assignments_reviewer ON plan_review_assignments(reviewer_id) WHERE revoked_at IS NULL;

-- 6) 批准票（四眼原则：同一修订的不同人各投一票，满足人数后才在同一事务里写最终决定并签发授权）。
CREATE TABLE plan_approvals (
  plan_id          uuid NOT NULL,
  revision         integer NOT NULL,
  reviewer_id      uuid NOT NULL REFERENCES users(id),
  on_behalf_of     uuid REFERENCES users(id),
  as_security      boolean NOT NULL DEFAULT false,
  idempotency_key  text NOT NULL,
  reason           text NOT NULL DEFAULT '',
  approved_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (plan_id, revision, reviewer_id),
  UNIQUE (plan_id, reviewer_id, idempotency_key),
  FOREIGN KEY (plan_id, revision) REFERENCES plan_revisions(plan_id, revision),
  CHECK (on_behalf_of IS NULL OR on_behalf_of <> reviewer_id)
);
-- 同一位被代理人只能被计一票。
CREATE UNIQUE INDEX plan_approvals_principal ON plan_approvals(plan_id, revision, on_behalf_of) WHERE on_behalf_of IS NOT NULL;
CREATE TRIGGER protect_plan_approvals BEFORE UPDATE OR DELETE ON plan_approvals
  FOR EACH ROW EXECUTE FUNCTION protect_plan_history();

-- 7) 最终决定不再只能由修订上的首位评审人写入：去掉该外键，改由触发器校验决定人确是被指派人（或其代理人）。
ALTER TABLE plan_decisions ADD COLUMN IF NOT EXISTS on_behalf_of uuid REFERENCES users(id);
DO $$
DECLARE c text;
BEGIN
  SELECT conname INTO c FROM pg_constraint
   WHERE conrelid='plan_decisions'::regclass AND contype='f' AND confrelid='plan_revisions'::regclass;
  IF c IS NOT NULL THEN
    EXECUTE format('ALTER TABLE plan_decisions DROP CONSTRAINT %I', c);
  END IF;
END $$;
ALTER TABLE plan_decisions ADD CONSTRAINT plan_decisions_revision_fkey
  FOREIGN KEY (plan_id, revision) REFERENCES plan_revisions(plan_id, revision);

CREATE FUNCTION check_plan_decider() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE requester uuid; primary_reviewer uuid;
BEGIN
  SELECT requested_by, reviewer_id INTO requester, primary_reviewer FROM plan_revisions WHERE plan_id=NEW.plan_id AND revision=NEW.revision;
  IF requester IS NULL OR NEW.reviewer_id = requester OR NEW.on_behalf_of = requester THEN
    RAISE EXCEPTION 'plan decider must not be the requester';
  END IF;
  IF NEW.reviewer_id = primary_reviewer AND NEW.on_behalf_of IS NULL THEN
    RETURN NEW;
  END IF;
  IF EXISTS (SELECT 1 FROM plan_review_assignments a WHERE a.plan_id=NEW.plan_id AND a.revision=NEW.revision AND a.revoked_at IS NULL
             AND a.reviewer_id = COALESCE(NEW.on_behalf_of, NEW.reviewer_id)) THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'plan decider is not an assigned reviewer';
END;
$$;
CREATE TRIGGER check_plan_decider BEFORE INSERT ON plan_decisions FOR EACH ROW EXECUTE FUNCTION check_plan_decider();

CREATE FUNCTION check_plan_approver() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE requester uuid;
BEGIN
  SELECT requested_by INTO requester FROM plan_revisions WHERE plan_id=NEW.plan_id AND revision=NEW.revision;
  IF requester IS NULL OR NEW.reviewer_id = requester OR NEW.on_behalf_of = requester THEN
    RAISE EXCEPTION 'plan approver must not be the requester';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM plan_review_assignments a WHERE a.plan_id=NEW.plan_id AND a.revision=NEW.revision AND a.revoked_at IS NULL
             AND a.reviewer_id = COALESCE(NEW.on_behalf_of, NEW.reviewer_id)) THEN
    RAISE EXCEPTION 'plan approver is not an assigned reviewer';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER check_plan_approver BEFORE INSERT ON plan_approvals FOR EACH ROW EXECUTE FUNCTION check_plan_approver();

-- 8) 通知渠道（通用 Webhook、企业微信群机器人、邮件）。secret 为加密信封，接口从不回显。
CREATE TABLE notify_settings (
  id             boolean PRIMARY KEY DEFAULT true CHECK (id),
  allowed_hosts  text[] NOT NULL DEFAULT '{}',
  updated_by     uuid REFERENCES users(id),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
INSERT INTO notify_settings(id) VALUES (true);

CREATE TABLE notify_channels (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind        text NOT NULL CHECK (kind IN ('webhook', 'wecom', 'email')),
  name        text NOT NULL UNIQUE CHECK (char_length(name) BETWEEN 1 AND 64),
  enabled     boolean NOT NULL DEFAULT true,
  config      jsonb NOT NULL DEFAULT '{}',
  secret      jsonb,
  created_by  uuid REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE notify_preferences (
  user_id     uuid PRIMARY KEY REFERENCES users(id),
  channels    uuid[] NOT NULL DEFAULT '{}',
  types       text[] NOT NULL DEFAULT '{review_pending,review_due_soon,review_escalated,task_needs_human,task_finished}',
  email       text NOT NULL DEFAULT '' CHECK (char_length(email) <= 254),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE notify_outbox (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  channel_id       uuid NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,
  user_id          uuid NOT NULL REFERENCES users(id),
  type             text NOT NULL,
  dedup_key        text NOT NULL CHECK (dedup_key <> ''),
  payload          jsonb NOT NULL,
  state            text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sent', 'failed')),
  attempts         integer NOT NULL DEFAULT 0,
  next_attempt_at  timestamptz NOT NULL DEFAULT now(),
  last_error       text NOT NULL DEFAULT '',
  created_at       timestamptz NOT NULL DEFAULT now(),
  sent_at          timestamptz,
  UNIQUE (channel_id, user_id, dedup_key)
);
CREATE INDEX notify_outbox_due ON notify_outbox(next_attempt_at, id) WHERE state='pending';
