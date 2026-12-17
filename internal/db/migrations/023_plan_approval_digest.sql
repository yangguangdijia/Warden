-- 批准票绑定评审人确认的摘要（含执行计划）：重新规划后旧票不再计入，评审人需按新计划重新批准。
ALTER TABLE plan_approvals ADD COLUMN digest text NOT NULL DEFAULT '';
ALTER TABLE plan_approvals DROP CONSTRAINT plan_approvals_pkey;
ALTER TABLE plan_approvals ADD PRIMARY KEY (plan_id, revision, digest, reviewer_id);
DROP INDEX plan_approvals_principal;
CREATE UNIQUE INDEX plan_approvals_principal ON plan_approvals(plan_id, revision, digest, on_behalf_of) WHERE on_behalf_of IS NOT NULL;
