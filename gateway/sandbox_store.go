package gateway

import (
	"context"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/internal/audit"
)

type sandboxLifecycleConn interface {
	sandboxPublicationDB
	QueryRow(context.Context, string, ...any) pgx.Row
	Release()
	Discard()
}
type sandboxLifecycleDB interface {
	sandboxPublicationDB
	Acquire(context.Context) (sandboxLifecycleConn, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	Audit(context.Context, audit.Entry)
}
type postgresLifecycleDB struct{ pool *pgxpool.Pool }

func (p postgresLifecycleDB) Acquire(ctx context.Context) (sandboxLifecycleConn, error) {
	c, err := p.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	return postgresLifecycleConn{c}, nil
}
func (p postgresLifecycleDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return p.pool.Exec(ctx, sql, args...)
}
func (p postgresLifecycleDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return p.pool.Query(ctx, sql, args...)
}
func (p postgresLifecycleDB) Audit(ctx context.Context, e audit.Entry) {
	_ = audit.Record(ctx, p.pool, e)
}

type postgresLifecycleConn struct{ *pgxpool.Conn }

func (c postgresLifecycleConn) Discard() { _ = c.Hijack().Close(context.Background()) }
