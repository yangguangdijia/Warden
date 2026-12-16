package envdisc

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxGitFiles    = 3000
	maxGitFileSize = 1 << 20
)

// DiscoverGitDir scans a checked-out repository for Kubernetes manifests, Helm charts/values
// and docker-compose files, producing a repo resource and deploys relations to the objects
// they describe (resolved later against the whole environment map).
func DiscoverGitDir(dir, repo string) Result {
	res := Result{Kind: "git", Scope: map[string]any{"repos": []string{repo}}}
	repoRef := Ref{ExternalID: "repo/" + repo}
	var manifests, charts, composes []string
	type target struct {
		ref      Ref
		inferred bool
		evidence string
	}
	targets := map[string]target{}
	addTarget := func(t Ref, inferred bool, evidence string) {
		key := t.Type + "|" + t.Namespace + "|" + t.Name
		if old, ok := targets[key]; ok && !old.inferred {
			return
		}
		targets[key] = target{t, inferred, evidence}
	}
	files := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() { // never follow symlinks out of the checkout
			return nil
		}
		files++
		if files > maxGitFiles {
			return errors.New("too many files")
		}
		name := strings.ToLower(d.Name())
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxGitFileSize {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		rel = filepath.ToSlash(rel)
		switch {
		case name == "chart.yaml":
			var c struct {
				Name string `yaml:"name"`
			}
			if yaml.Unmarshal(data, &c) == nil && c.Name != "" {
				charts = append(charts, rel)
				addTarget(Ref{Type: TypeWorkload, Name: c.Name}, true, "Helm Chart "+rel)
			}
		case strings.HasPrefix(name, "values") && isHelmValues(data):
			chart := chartNameNear(filepath.Dir(path), dir)
			if chart != "" {
				addTarget(Ref{Type: TypeWorkload, Name: chart}, true, "Helm values "+rel)
			}
		case strings.HasPrefix(name, "docker-compose") || strings.HasPrefix(name, "compose."):
			var c struct {
				Services map[string]any `yaml:"services"`
			}
			if yaml.Unmarshal(data, &c) == nil && len(c.Services) > 0 {
				composes = append(composes, rel)
				for svc := range c.Services {
					addTarget(Ref{Type: TypeWorkload, Name: svc}, true, "docker-compose "+rel)
				}
			}
		default:
			if bytes.Contains(data, []byte("{{")) { // Helm template, not plain YAML
				return nil
			}
			found := false
			dec := yaml.NewDecoder(bytes.NewReader(data))
			for {
				var doc struct {
					Kind     string `yaml:"kind"`
					Metadata struct {
						Name      string `yaml:"name"`
						Namespace string `yaml:"namespace"`
					} `yaml:"metadata"`
				}
				if err := dec.Decode(&doc); err != nil {
					if errors.Is(err, io.EOF) {
						break
					}
					break
				}
				typ := map[string]string{"Deployment": TypeWorkload, "StatefulSet": TypeWorkload, "DaemonSet": TypeWorkload,
					"Service": TypeService, "Ingress": TypeIngress}[doc.Kind]
				if typ == "" || doc.Metadata.Name == "" {
					continue
				}
				found = true
				addTarget(Ref{Type: typ, Namespace: doc.Metadata.Namespace, Name: doc.Metadata.Name}, false, doc.Kind+" "+rel)
			}
			if found {
				manifests = append(manifests, rel)
			}
		}
		return nil
	})
	if err != nil {
		res.errf("仓库 %s 文件过多，仅扫描了前 %d 个", repo, maxGitFiles)
	}
	sort.Strings(manifests)
	sort.Strings(charts)
	sort.Strings(composes)
	res.add(Resource{Type: TypeRepo, Name: repo, ExternalID: repoRef.ExternalID,
		Attributes: map[string]any{"manifests": capList(manifests), "charts": capList(charts), "composeFiles": capList(composes)}})
	keys := make([]string, 0, len(targets))
	for k := range targets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t := targets[k]
		res.rel(repoRef, t.ref, RelDeploys, t.inferred, t.evidence)
	}
	return res
}

func capList(v []string) []string {
	if v == nil {
		return []string{}
	}
	if len(v) > 50 {
		return v[:50]
	}
	return v
}

func isHelmValues(data []byte) bool {
	var v struct {
		Image struct {
			Repository string `yaml:"repository"`
		} `yaml:"image"`
	}
	return yaml.Unmarshal(data, &v) == nil && v.Image.Repository != ""
}

// chartNameNear finds the Chart.yaml next to (or above, within root) a values file.
func chartNameNear(dir, root string) string {
	for d := dir; strings.HasPrefix(d, root); d = filepath.Dir(d) {
		data, err := os.ReadFile(filepath.Join(d, "Chart.yaml"))
		if err == nil {
			var c struct {
				Name string `yaml:"name"`
			}
			if yaml.Unmarshal(data, &c) == nil {
				return c.Name
			}
		}
		if d == root || d == filepath.Dir(d) {
			break
		}
	}
	return ""
}
