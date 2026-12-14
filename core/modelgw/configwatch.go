package modelgw

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

// DefaultConfigPollInterval bounds how long another core instance may serve a stale configuration.
const DefaultConfigPollInterval = 5 * time.Second

func dbVersion(v string) (int64, bool) {
	if !strings.HasPrefix(v, "db-") {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(v, "db-"), 10, 64)
	return n, err == nil && n > 0
}

// RefreshConfig reloads the configuration when the database holds a newer version.
// It reports whether the in-memory version changed.
func (g *Gateway) RefreshConfig(ctx context.Context) (bool, error) {
	if g.pool == nil {
		return false, nil
	}
	var latest *int64
	if err := g.pool.QueryRow(ctx, `SELECT max(version) FROM model_configs`).Scan(&latest); err != nil {
		return false, err
	}
	if latest == nil {
		return false, nil
	}
	g.configMu.RLock()
	before := g.version
	g.configMu.RUnlock()
	if current, ok := dbVersion(before); ok && current >= *latest {
		return false, nil
	}
	if err := g.LoadActiveConfig(ctx); err != nil {
		return false, err
	}
	g.configMu.RLock()
	defer g.configMu.RUnlock()
	return g.version != before, nil
}

// WatchConfig polls the configuration version until ctx ends. Polling a monotonic
// bigserial is used instead of LISTEN/NOTIFY so a dropped connection cannot lose an update.
func (g *Gateway) WatchConfig(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultConfigPollInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c, cancel := context.WithTimeout(ctx, interval+5*time.Second)
			changed, err := g.RefreshConfig(c)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("模型配置刷新失败，继续使用当前版本", "err", err)
			} else if changed {
				slog.Info("模型配置已切换", "version", g.currentVersion())
			}
		}
	}
}

func (g *Gateway) currentVersion() string {
	g.configMu.RLock()
	defer g.configMu.RUnlock()
	return g.version
}
