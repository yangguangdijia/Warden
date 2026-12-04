// core/missions/match.go
package missions

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/tasks"
)

var (
	nsMention = regexp.MustCompile(`(?i)([a-z0-9][a-z0-9.-]*)\s*命名空间|(?:命名空间|namespace)\s*[:：]?\s*([a-z0-9][a-z0-9.-]*)`)
	repoToken = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

func namespaceMentions(input string) []string {
	var out []string
	for _, m := range nsMention.FindAllStringSubmatch(input, -1) {
		if v := m[1] + m[2]; !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// repoMentions returns org/repo tokens; URLs and deeper paths are not repositories.
func repoMentions(input string) []string {
	var out []string
	split := func(r rune) bool {
		return !(r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_.-/", r)))
	}
	for _, tok := range strings.FieldsFunc(input, split) {
		tok = strings.TrimRight(tok, ".")
		if repoToken.MatchString(tok) && !slices.Contains(out, tok) {
			out = append(out, tok)
		}
	}
	return out
}

// covers: every explicitly mentioned resource is in scope (or scope has *).
func covers(scope, mentioned []string) bool {
	if slices.Contains(scope, "*") {
		return true
	}
	for _, m := range mentioned {
		if !slices.Contains(scope, m) {
			return false
		}
	}
	return true
}

// Match scores visible running Bots deterministically (spec section 9.3).
func (s *Service) Match(ctx context.Context, u *bots.User, input string) ([]Candidate, error) {
	if strings.TrimSpace(input) == "" || len([]rune(input)) > tasks.MaxInput {
		return nil, bad("bad_input", "任务需求不能为空且不超过 %d 字", tasks.MaxInput)
	}
	rows, err := s.Pool.Query(ctx, `SELECT b.id::text, b.name, b.display_name, b.role, b.trust_level, c.yaml, r.spec
		FROM bots b JOIN bot_versions v ON v.bot_id=b.id AND v.version=b.current_version
		JOIN charters c ON c.id=v.charter_id JOIN roles r ON r.name=b.role
		WHERE b.status='running' AND `+visibleBot, vis(u)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	lower := strings.ToLower(input)
	namespaces, repos := namespaceMentions(input), repoMentions(input)
	out := []Candidate{}
	for rows.Next() {
		var c Candidate
		var yaml string
		var spec []byte
		if err := rows.Scan(&c.BotID, &c.Name, &c.DisplayName, &c.Role, &c.trust, &yaml, &spec); err != nil {
			return nil, err
		}
		ch, err := charter.Parse(yaml)
		if err != nil || !covers(ch.Spec.Scope.Namespaces, namespaces) || !covers(ch.Spec.Scope.Repos, repos) {
			continue
		}
		var role struct {
			Keywords []string `json:"keywords"`
		}
		_ = json.Unmarshal(spec, &role)
		var words []string
		for _, k := range role.Keywords {
			if k = strings.TrimSpace(k); k != "" && strings.Contains(lower, strings.ToLower(k)) && !slices.Contains(words, k) && len(words) < 5 {
				words = append(words, k)
			}
		}
		var res []string
		sc := ch.Spec.Scope
		for _, v := range slices.Concat(sc.Clusters, sc.Namespaces, sc.Repos) {
			if v != "*" && strings.Contains(input, v) && !slices.Contains(res, v) {
				res = append(res, v)
			}
		}
		c.Score = len(words) + 3*len(res)
		c.Reasons = []string{}
		if len(words) > 0 {
			c.Reasons = append(c.Reasons, "关键词："+strings.Join(words, "、"))
		}
		if len(res) > 0 {
			c.Reasons = append(c.Reasons, "资源："+strings.Join(res, "、"))
		}
		if c.Score > 0 {
			out = append(out, c)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].trust != out[j].trust {
			return out[i].trust > out[j].trust
		}
		return out[i].Name < out[j].Name
	})
	kept := []Candidate{}
	for _, c := range out {
		if 2*c.Score >= out[0].Score && len(kept) < MaxAutoMatch {
			kept = append(kept, c)
		}
	}
	return kept, nil
}
