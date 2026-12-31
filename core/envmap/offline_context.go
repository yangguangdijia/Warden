package envmap

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/envdisc"
)

const offlineEvidenceAge = 24 * time.Hour
const offlineResourceLimit = 1024

var offlineID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}$`)

// SourceObservation is supplied by the trusted synthetic fixture owner, not a
// service or an operator's URL. Nil ReadOnly means the posture is unknown.
type SourceObservation struct {
	Name       string
	Kind       string
	ObservedAt time.Time
	Reachable  bool
	ReadOnly   *bool
}

type SourcePosture struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	State       string `json:"state"`
	ReadAllowed bool   `json:"readAllowed"`
}

// OfflinePosture interprets an observation; it does not contact a source, grant
// writes, or establish that a real installation has the asserted permissions.
func OfflinePosture(o SourceObservation, now time.Time) SourcePosture {
	p := SourcePosture{Name: o.Name, Kind: o.Kind, State: "unknown"}
	switch o.Kind {
	case "k8s", "prometheus", "git", "xingshu":
	default:
		return p
	}
	if !offlineID.MatchString(o.Name) || o.ObservedAt.IsZero() || now.IsZero() || o.ObservedAt.After(now) || now.Sub(o.ObservedAt) >= offlineEvidenceAge {
		return p
	}
	switch {
	case !o.Reachable:
		p.State = "unreachable"
	case o.ReadOnly == nil:
		p.State = "permission_unknown"
	case !*o.ReadOnly:
		p.State = "write_permission_reported"
	default:
		p.State = "read_only"
		p.ReadAllowed = true
	}
	return p
}

// OfflineSnapshot contains only pre-normalized, already supplied fixtures. It
// never accepts a provider, URL, broker, or callable tool.
type OfflineSnapshot struct {
	Resources []Resource
	Relations []Relation
	Sources   []SourceObservation
}

type OfflineBoundary struct {
	Viewer                    Viewer
	Charter, Owner, Requester charter.Scope
	Plan                      *charter.Scope
}

type ContextNode struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Target Target `json:"target"`
}

type ContextEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}

type OneHopContext struct {
	Root      ContextNode   `json:"root"`
	Neighbors []ContextNode `json:"neighbors"`
	Relations []ContextEdge `json:"relations"`
	Mode      string        `json:"mode"`
}

// OfflineOneHop returns only edges incident to the authorized root whose other
// endpoint and relation source also pass checks. Hidden nodes cannot affect output.
func OfflineOneHop(snapshot OfflineSnapshot, root string, b OfflineBoundary, now time.Time) (OneHopContext, error) {
	denied := errors.New("target unavailable within the current scope")
	if !offlineID.MatchString(root) || len(snapshot.Resources) > offlineResourceLimit || len(snapshot.Relations) > 4*offlineResourceLimit || len(snapshot.Sources) > 64 {
		return OneHopContext{}, denied
	}
	sources := map[string]string{}
	sourceIDs := map[string]bool{}
	for _, s := range snapshot.Sources {
		if sourceIDs[s.Name] {
			return OneHopContext{}, errors.New("duplicate synthetic source identity")
		}
		sourceIDs[s.Name] = true
		if p := OfflinePosture(s, now); p.ReadAllowed {
			sources[p.Name] = p.Kind
		}
	}
	if b.Plan == nil {
		return OneHopContext{}, denied
	}
	effective := grants.EffectiveScope(b.Charter, b.Owner, b.Requester, b.Plan)
	visible := map[string]ContextNode{}
	ids := map[string]bool{}
	for _, r := range snapshot.Resources {
		if !offlineID.MatchString(r.ID) || ids[r.ID] {
			return OneHopContext{}, errors.New("invalid or duplicate synthetic resource identity")
		}
		ids[r.ID] = true
		if r.Status != "confirmed" || !offlineID.MatchString(r.Name) {
			continue
		}
		// Never take a fixture's precomputed target or derive authority from visibility.
		r.Target = offlineTarget(r, sources)
		if r.Target == nil || !Visible(b.Viewer, r) || !within(effective, r.Target.Scope) || !within(b.Viewer.Scopes, r.Target.Scope) {
			continue
		}
		visible[r.ID] = ContextNode{ID: r.ID, Type: r.Type, Name: r.Name, Target: *r.Target}
	}
	n, ok := visible[root]
	if !ok {
		return OneHopContext{}, denied
	}
	out := OneHopContext{Root: n, Neighbors: []ContextNode{}, Relations: []ContextEdge{}, Mode: "metadata_only"}
	neighbors := map[string]bool{}
	edges := map[ContextEdge]bool{}
	for _, rel := range snapshot.Relations {
		if rel.From == rel.To || (rel.From != root && rel.To != root) || sources[rel.Connection] == "" || !knownRelation(rel.Type) {
			continue
		}
		if _, ok := visible[rel.From]; !ok {
			continue
		}
		if _, ok := visible[rel.To]; !ok {
			continue
		}
		e := ContextEdge{From: rel.From, To: rel.To, Type: rel.Type}
		if edges[e] {
			continue
		}
		edges[e] = true
		other := e.To
		if other == root {
			other = e.From
		}
		neighbors[other] = true
		out.Relations = append(out.Relations, e)
	}
	for id := range neighbors {
		out.Neighbors = append(out.Neighbors, visible[id])
	}
	slices.SortFunc(out.Neighbors, func(a, b ContextNode) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(out.Relations, func(a, b ContextEdge) int {
		if v := strings.Compare(a.From, b.From); v != 0 {
			return v
		}
		if v := strings.Compare(a.To, b.To); v != 0 {
			return v
		}
		return strings.Compare(a.Type, b.Type)
	})
	return out, nil
}

func knownRelation(kind string) bool {
	switch kind {
	case envdisc.RelRunsIn, envdisc.RelDependsOn, envdisc.RelExposes, envdisc.RelMonitors, envdisc.RelDeploys:
		return true
	}
	return false
}

func offlineTarget(r Resource, kinds map[string]string) *Target {
	filtered := map[string]SourceEntry{}
	for name, source := range r.Sources {
		if kinds[name] != "" {
			filtered[name] = source
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	r.Sources = filtered
	if _, ok := filtered[r.Connection]; !ok {
		r.Connection = ""
	}
	t := TargetOf(r, kinds)
	if t == nil {
		return nil
	}
	for _, list := range [][]string{t.Scope.Clusters, t.Scope.Namespaces, t.Scope.Repos, t.Scope.Metrics} {
		for _, value := range list {
			if !offlineID.MatchString(value) {
				return nil
			}
		}
	}
	// The offline contract never confers execution, even when a direct source is present.
	t.Executable = false
	return t
}
