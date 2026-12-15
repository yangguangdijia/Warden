-- 企业身份接入（OIDC 单点登录）与一人多团队。
--
-- 第一段：一人多团队。users.team 保留为「主团队」（申请 Bot 时的默认团队，
-- 兼容旧接口），真正的成员关系在 user_teams；团队负责人只对 is_lead 的团队生效。
CREATE TABLE user_teams (
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  team       text NOT NULL CHECK (team <> ''),
  is_lead    boolean NOT NULL DEFAULT false,
  source     text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual','sso')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, team)
);
CREATE INDEX user_teams_team_idx ON user_teams(team);

-- 旧数据：每个有团队的用户成为该团队成员；原 lead 角色只对原团队生效。
INSERT INTO user_teams(user_id, team, is_lead)
  SELECT id, team, 'lead' = ANY(roles) FROM users WHERE team <> ''
  ON CONFLICT DO NOTHING;

-- 兼容写入路径（旧脚本、测试夹具直接写 users.team）沿用「一人一团队」语义：
-- 改主团队即离开旧团队、加入新团队。用户服务自己维护多团队成员关系时，在事务内
-- SET LOCAL warden.memberships_managed='on' 跳过此触发器。
CREATE FUNCTION user_primary_team_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF coalesce(current_setting('warden.memberships_managed', true), '') = 'on' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.team <> '' AND OLD.team IS DISTINCT FROM NEW.team THEN
    DELETE FROM user_teams WHERE user_id = NEW.id AND team = OLD.team;
  END IF;
  IF NEW.team <> '' THEN
    INSERT INTO user_teams(user_id, team, is_lead) VALUES (NEW.id, NEW.team, 'lead' = ANY(NEW.roles))
      ON CONFLICT DO NOTHING;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER users_primary_team_membership AFTER INSERT OR UPDATE OF team ON users
  FOR EACH ROW EXECUTE FUNCTION user_primary_team_membership();

-- 第二段：企业身份。
ALTER TABLE users
  ADD COLUMN auth_source text NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local','sso')),
  ADD COLUMN sso_roles   text[] NOT NULL DEFAULT '{}',
  ADD COLUMN departed_at timestamptz;

-- 单行配置；client_secret 只存密文（AES-256-GCM），接口不回显。
CREATE TABLE sso_config (
  id                 int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  enabled            boolean NOT NULL DEFAULT false,
  display_name       text NOT NULL DEFAULT '企业账号',
  issuer             text NOT NULL DEFAULT '',
  client_id          text NOT NULL DEFAULT '',
  client_secret_enc  text NOT NULL DEFAULT '',
  redirect_url       text NOT NULL DEFAULT '',
  scopes             text[] NOT NULL DEFAULT '{openid,profile,email}',
  claim_username     text NOT NULL DEFAULT 'preferred_username',
  claim_email        text NOT NULL DEFAULT 'email',
  claim_name         text NOT NULL DEFAULT 'name',
  claim_groups       text NOT NULL DEFAULT 'groups',
  allowed_domains    text[] NOT NULL DEFAULT '{}',
  required_groups    text[] NOT NULL DEFAULT '{}',
  auto_create        boolean NOT NULL DEFAULT true,
  link_by_email      boolean NOT NULL DEFAULT false,
  sso_only           boolean NOT NULL DEFAULT false,
  break_glass_users  text[] NOT NULL DEFAULT '{}',
  inactive_days      int NOT NULL DEFAULT 0 CHECK (inactive_days >= 0),
  auto_disable       boolean NOT NULL DEFAULT false,
  updated_at         timestamptz NOT NULL DEFAULT now(),
  updated_by         text NOT NULL DEFAULT ''
);
INSERT INTO sso_config(id) VALUES (1);

-- 组 → 团队 / 平台角色映射。每次单点登录按映射重算来源为 sso 的成员关系与角色。
CREATE TABLE sso_group_mappings (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  group_name text NOT NULL CHECK (group_name <> ''),
  team       text NOT NULL DEFAULT '',
  is_lead    boolean NOT NULL DEFAULT false,
  roles      text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (group_name, team)
);

-- 身份提供方账号（iss + sub）与本地用户的绑定。
CREATE TABLE user_identities (
  issuer     text NOT NULL,
  subject    text NOT NULL,
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email      text NOT NULL DEFAULT '',
  groups     text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz,
  PRIMARY KEY (issuer, subject)
);
CREATE INDEX user_identities_user_idx ON user_identities(user_id);

-- 授权码流程的一次性状态（state 只存哈希；nonce 与 PKCE verifier 仅服务端持有）。
CREATE TABLE sso_login_states (
  state_hash    text PRIMARY KEY,
  nonce         text NOT NULL,
  code_verifier text NOT NULL,
  next_path     text NOT NULL DEFAULT '/',
  expires_at    timestamptz NOT NULL
);
