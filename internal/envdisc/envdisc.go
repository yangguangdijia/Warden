// Package envdisc turns read-only answers from Kubernetes, Prometheus and Git into a
// normalized list of environment resources and relations. It holds no credentials: the
// broker runs it with a Getter that injects them, and core only ever sees the Result.
package envdisc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Resource types (mirrors the resources.type check constraint).
const (
	TypeCluster     = "cluster"
	TypeNamespace   = "namespace"
	TypeWorkload    = "workload"
	TypeService     = "service"
	TypeIngress     = "ingress"
	TypeHost        = "host"
	TypeDatabase    = "database"
	TypeRepo        = "repo"
	TypeAlertTarget = "alert_target"
	TypeAlertRule   = "alert_rule"
)

// Relation types.
const (
	RelRunsIn    = "runs_in"
	RelDependsOn = "depends_on"
	RelExposes   = "exposes"
	RelMonitors  = "monitors"
	RelDeploys   = "deploys"
)

// Resource is one discovered object. ExternalID is unique within its connection.
type Resource struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	ExternalID string `json:"externalId"`
	// Cluster is the Kubernetes cluster name for cluster-scoped objects; with Namespace and
	// Name it is the cross-source merge identity.
	Cluster string `json:"cluster,omitempty"`
	// Link is the object's page in the source platform (e.g. a 星枢 console path).
	Link       string         `json:"link,omitempty"`
	Attributes map[string]any `json:"attributes"`
	// Hints are suggestions for the human-maintained fields (env, group = business system
	// name, team), applied only when the resource is first recorded.
	Hints map[string]string `json:"hints,omitempty"`
}

// Ref points at a relation end. ExternalID refers to a resource of the same scan; otherwise
// Type/Namespace/Name are resolved against the whole map (Namespace "" = any, if unique).
type Ref struct {
	ExternalID string `json:"externalId,omitempty"`
	Type       string `json:"type,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name,omitempty"`
}

// Relation is a directed edge.
type Relation struct {
	From     Ref    `json:"from"`
	To       Ref    `json:"to"`
	Type     string `json:"type"`
	Inferred bool   `json:"inferred,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// Result is what one discovery run returns.
type Result struct {
	Kind      string         `json:"kind"`
	Scope     map[string]any `json:"scope"`
	Resources []Resource     `json:"resources"`
	Relations []Relation     `json:"relations"`
	Errors    []string       `json:"errors"`
}

// Fetcher is the read-only access a Source gets. The broker implements it, adding the
// connection's credential and refusing any path the Source did not declare in ReadPaths.
type Fetcher interface {
	Get(ctx context.Context, path, query string) (status int, body []byte, err error)
	// Checkout makes a shallow read-only copy of repo and returns its directory.
	Checkout(ctx context.Context, repo string) (dir string, cleanup func(), err error)
}

// Conn describes the connection a Source runs against (no credential).
type Conn struct {
	Name     string
	Endpoint string
	Config   map[string]any
	Scope    Scope
}

// Scope limits what a discovery may read (from the connection's config "scope").
type Scope struct {
	Namespaces []string `json:"namespaces,omitempty"`
	Repos      []string `json:"repos,omitempty"`
	Clusters   []string `json:"clusters,omitempty"`
}

// Source is a pluggable discovery data source.
type Source interface {
	Kind() string
	// Label is the user-facing name.
	Label() string
	// ValidateScope rejects a scope the source cannot honour.
	ValidateScope(Scope) error
	// ReadPaths reports whether a GET path is one this source needs (allow-list).
	ReadPath(path string) bool
	Discover(ctx context.Context, f Fetcher, c Conn) Result
}

var registry = map[string]Source{}

// Register adds a source; call from init.
func Register(s Source) { registry[s.Kind()] = s }

// Lookup returns the source for a connection kind.
func Lookup(kind string) (Source, bool) { s, ok := registry[kind]; return s, ok }

// Kinds lists registered kinds, sorted.
func Kinds() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MergeKey is the cross-source identity of a resource discovered on connection conn.
// Kubernetes objects merge on cluster+namespace+name (workloads and databases share a
// key, since classification may differ by source); everything else stays per source.
func MergeKey(conn string, r Resource) string {
	if r.Cluster != "" {
		switch r.Type {
		case TypeCluster:
			return "k8s|" + r.Cluster
		case TypeNamespace:
			return "k8s|" + r.Cluster + "|ns|" + r.Namespace
		case TypeWorkload, TypeDatabase:
			return "k8s|" + r.Cluster + "|workload|" + r.Namespace + "|" + r.Name
		case TypeService, TypeIngress:
			return "k8s|" + r.Cluster + "|" + r.Type + "|" + r.Namespace + "|" + r.Name
		}
	}
	if ip, _ := r.Attributes["ip"].(string); ip != "" && r.Type == TypeHost {
		return "host|" + ip
	}
	if addr, _ := r.Attributes["address"].(string); addr != "" && r.Type == TypeDatabase && r.Cluster == "" {
		return "db|" + addr
	}
	return "src|" + conn + "|" + r.ExternalID
}

// Getter performs one read-only GET against the upstream (credentials added by the caller).
type Getter func(ctx context.Context, path, query string) (status int, body []byte, err error)

// AttrHash is a stable digest of a resource's discovered attributes.
func AttrHash(attrs map[string]any) string {
	b, _ := json.Marshal(attrs) // encoding/json sorts map keys
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func (r *Result) add(res Resource) {
	if res.Attributes == nil {
		res.Attributes = map[string]any{}
	}
	r.Resources = append(r.Resources, res)
}

func (r *Result) rel(from, to Ref, typ string, inferred bool, evidence string) {
	r.Relations = append(r.Relations, Relation{From: from, To: to, Type: typ, Inferred: inferred, Evidence: evidence})
}

func (r *Result) errf(format string, a ...any) {
	if len(r.Errors) < 50 {
		r.Errors = append(r.Errors, fmt.Sprintf(format, a...))
	}
}

func getJSON(ctx context.Context, get Getter, path, query string, v any) error {
	st, body, err := get(ctx, path, query)
	if err != nil {
		return err
	}
	switch st {
	case 200:
	case 401, 403:
		return fmt.Errorf("无权限读取 %s（HTTP %d）", path, st)
	case 404:
		return fmt.Errorf("%s 不存在（HTTP 404）", path)
	default:
		return fmt.Errorf("读取 %s 失败（HTTP %d）", path, st)
	}
	return json.Unmarshal(body, v)
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// dbImages are image name fragments classifying a workload as a database.
var dbImages = []string{"postgres", "mysql", "mariadb", "mongo", "redis", "clickhouse", "elasticsearch", "etcd", "cassandra", "tidb", "oceanbase", "kafka", "rabbitmq"}

func looksLikeDatabase(images []string) bool {
	for _, img := range images {
		base := strings.ToLower(img)
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		for _, d := range dbImages {
			if strings.HasPrefix(base, d) {
				return true
			}
		}
	}
	return false
}
