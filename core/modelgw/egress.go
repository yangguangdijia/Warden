package modelgw

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type DataClass string

const (
	DataInternal   DataClass = "internal_only"
	DataPublic     DataClass = "public"
	NetworkPrivate           = "private"
	NetworkPublic            = "public"
)

var ErrModelEgress = errors.New("模型路由未获准处理该数据")

// Bot and task requests carry operational context. Text, prompts and request
// attachments cannot opt them out of the internal-only classification.
func dataClass(req Request) (DataClass, error) {
	switch req.DataClass {
	case "", DataInternal:
		return DataInternal, nil
	case DataPublic:
		if req.BotID == "" && req.TaskID == "" {
			return DataPublic, nil
		}
	}
	return "", ErrModelEgress
}

func privateAddress(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLoopback()
}

func privateEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && privateAddress(u.Hostname())
}

func validateNetworks(ps []Provider) error {
	for i, p := range ps {
		switch p.Network {
		case "", NetworkPublic:
		case NetworkPrivate:
			if !privateEndpoint(p.BaseURL) {
				return fmt.Errorf("provider %d: private network requires a literal private or loopback address", i)
			}
		default:
			return fmt.Errorf("provider %d: invalid network class", i)
		}
	}
	return nil
}

// A private model never uses proxy settings, DNS, or redirects. The socket
// boundary rechecks the address, even if a protocol changes URL construction.
func privateHTTPClient(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		MaxIdleConns:        32,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err != nil || !privateAddress(host) {
				return nil, ErrModelEgress
			}
			return d.DialContext(ctx, network, address)
		},
	}
	c := newHTTPClient(timeout)
	c.Transport = t
	return c
}

func privateProviders(ps []Provider) []Provider {
	out := make([]Provider, 0, len(ps))
	for _, p := range ps {
		if p.Network == NetworkPrivate && privateEndpoint(p.BaseURL) {
			out = append(out, p)
		}
	}
	return out
}

// The frozen route cannot resurrect a withdrawn private endpoint. Read the
// latest DB row instead of relying on the potentially stale poller state.
func (g *Gateway) authorizePrivate(ctx context.Context, p Provider, role ModelRole) error {
	if g.pool == nil || p.Network != NetworkPrivate || !privateEndpoint(p.BaseURL) {
		return ErrModelEgress
	}
	var version int64
	var payload []byte
	err := g.pool.QueryRow(ctx, `SELECT version,providers_json FROM model_configs ORDER BY version DESC LIMIT 1`).Scan(&version, &payload)
	var active []Provider
	if errors.Is(err, pgx.ErrNoRows) {
		g.configMu.RLock()
		_, databaseActive := dbVersion(g.version)
		if !databaseActive {
			active = append([]Provider(nil), g.providers...)
		}
		g.configMu.RUnlock()
	} else if err != nil {
		return ErrModelEgress
	} else {
		s, err := decodeSnapshot(version, payload)
		if err != nil {
			return ErrModelEgress
		}
		active = s.Providers
	}
	for _, current := range privateProviders(roleProviders(active, p.Tier, role)) {
		if p.Name == current.Name && p.BaseURL == current.BaseURL && p.Model == current.Model && p.ProtocolName() == current.ProtocolName() &&
			p.Deployment == current.Deployment && p.APIVersion == current.APIVersion && p.APIKey == current.APIKey && maps.Equal(p.Headers, current.Headers) && slices.Equal(p.Roles, current.Roles) {
			return nil
		}
	}
	return ErrModelEgress
}
