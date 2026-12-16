-- 025: environment map (resources discovered read-only through the broker from pluggable
-- data sources: k8s, prometheus, git, xingshu), business systems,
-- discovery runs, re-scan differences awaiting confirmation, and scheduled re-scans.

CREATE TABLE business_systems (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 128),
  description text NOT NULL DEFAULT '',
  owner       text NOT NULL DEFAULT '',
  team        text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE resources (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  type            text NOT NULL CHECK (type IN ('cluster','namespace','workload','service','ingress','host','database','repo','alert_target','alert_rule')),
  name            text NOT NULL,
  namespace       text NOT NULL DEFAULT '',
  cluster         text NOT NULL DEFAULT '',
  -- merge_key identifies one real object across data sources: k8s objects merge on
  -- cluster name + namespace + name, so a direct K8s scan and 星枢 never duplicate them.
  merge_key       text NOT NULL UNIQUE,
  connection      text NOT NULL REFERENCES connections(name) ON UPDATE CASCADE,  -- first source
  external_id     text NOT NULL,
  link            text NOT NULL DEFAULT '',   -- page in the source platform (e.g. 星枢), if any
  -- per-source view: {"<connection>": {"externalId","link","attributes","hash","seenAt"}}
  sources         jsonb NOT NULL DEFAULT '{}',
  attributes      jsonb NOT NULL DEFAULT '{}',
  -- Human-maintained fields: a re-scan never writes these.
  business_system uuid REFERENCES business_systems(id) ON DELETE SET NULL,
  env             text NOT NULL DEFAULT '' CHECK (env IN ('','prod','staging','test')),
  owner_team      text NOT NULL DEFAULT '',
  criticality     text NOT NULL DEFAULT '' CHECK (criticality IN ('','low','medium','high','critical')),
  status          text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','confirmed','retired')),
  source          text NOT NULL DEFAULT 'discovery',
  first_seen_at   timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now(),
  confirmed_by    text NOT NULL DEFAULT '',
  confirmed_at    timestamptz,
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX resources_sources ON resources USING gin (sources);
CREATE INDEX resources_type_status ON resources(type, status);
CREATE INDEX resources_system ON resources(business_system);

CREATE TABLE resource_relations (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  from_id     uuid NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  to_id       uuid NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  type        text NOT NULL CHECK (type IN ('runs_in','depends_on','exposes','monitors','deploys')),
  inferred    boolean NOT NULL DEFAULT false,
  -- connection whose scan produced the edge; '' = entered by a person (never replaced by scans)
  connection  text NOT NULL DEFAULT '',
  evidence    text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (from_id, to_id, type, connection)
);
CREATE INDEX resource_relations_to ON resource_relations(to_id);

CREATE TABLE discovery_runs (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  triggered_by text NOT NULL,
  trigger      text NOT NULL DEFAULT 'manual' CHECK (trigger IN ('manual','schedule','onboarding')),
  connection   text NOT NULL REFERENCES connections(name) ON UPDATE CASCADE,
  scope        jsonb NOT NULL DEFAULT '{}',
  status       text NOT NULL DEFAULT 'running' CHECK (status IN ('running','completed','failed')),
  started_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz,
  stats        jsonb NOT NULL DEFAULT '{}',
  errors       jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX discovery_runs_conn ON discovery_runs(connection, started_at DESC);

CREATE TABLE resource_changes (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  resource_id uuid NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  run_id      uuid REFERENCES discovery_runs(id) ON DELETE SET NULL,
  connection  text NOT NULL DEFAULT '',
  kind        text NOT NULL CHECK (kind IN ('added','removed','modified')),
  before      jsonb NOT NULL DEFAULT '{}',
  after       jsonb NOT NULL DEFAULT '{}',
  status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','rejected','superseded')),
  decided_by  text NOT NULL DEFAULT '',
  decided_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX resource_changes_one_pending ON resource_changes(resource_id, connection) WHERE status='pending';
CREATE INDEX resource_changes_status ON resource_changes(status, created_at DESC);

CREATE TABLE discovery_schedules (
  connection  text PRIMARY KEY REFERENCES connections(name) ON UPDATE CASCADE ON DELETE CASCADE,
  minutes     integer NOT NULL CHECK (minutes BETWEEN 60 AND 10080),
  enabled     boolean NOT NULL DEFAULT true,
  next_at     timestamptz NOT NULL,
  created_by  text NOT NULL,
  last_run    uuid,
  last_reason text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now()
);
