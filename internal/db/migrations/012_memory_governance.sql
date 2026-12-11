CREATE TABLE memory_candidates (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), scope_type text NOT NULL CHECK(scope_type IN ('global','project','bot','user')),
 scope_id text NOT NULL CHECK (length(btrim(scope_id))>0 AND (scope_type<>'global' OR scope_id='global')),
 mem_key text NOT NULL, content text NOT NULL, content_sha256 text NOT NULL,
 source_task_id uuid, source_bot_id uuid, submitted_by uuid,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','blocked_forgotten')),
 expires_at timestamptz, reviewed_by uuid, reviewed_at timestamptz, review_note text, promoted_memory_id uuid,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE memories (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), candidate_id uuid REFERENCES memory_candidates(id),
 scope_type text NOT NULL CHECK(scope_type IN ('global','project','bot','user')),
 scope_id text NOT NULL CHECK (length(btrim(scope_id))>0 AND (scope_type<>'global' OR scope_id='global')),
 mem_key text NOT NULL, content text NOT NULL, content_sha256 text NOT NULL,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','superseded','expired','forgotten')),
 supersedes_id uuid REFERENCES memories(id), expires_at timestamptz,
 approved_by uuid NOT NULL, approved_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX memories_active_scope_key ON memories(scope_type,scope_id,mem_key) WHERE status='active';
CREATE TABLE memory_tombstones (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), memory_id uuid, scope_type text NOT NULL,
 scope_id text NOT NULL, mem_key text NOT NULL, content_sha256 text NOT NULL,
 forgotten_by uuid NOT NULL, reason text, forgotten_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX memory_tombstones_memory ON memory_tombstones(memory_id);
CREATE INDEX memory_tombstones_hash ON memory_tombstones(scope_type,scope_id,content_sha256);
CREATE INDEX memory_tombstones_key_hash ON memory_tombstones(scope_type,scope_id,mem_key,content_sha256);
