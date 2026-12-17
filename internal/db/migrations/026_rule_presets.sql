-- 026 周期任务与值守规则可预设工具与目标范围：有预设时生成的需求直接进入评审，没有时停在待补充。
ALTER TABLE schedules ADD COLUMN preset jsonb;
ALTER TABLE watches ADD COLUMN preset jsonb;
