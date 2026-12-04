package roles

import "testing"

func TestLoadDirReadsP1Fields(t *testing.T) {
	list, err := LoadDir("../../roles")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Role{}
	for _, r := range list {
		byName[r.Name] = r
	}
	k8s, rev := byName["k8s-troubleshooter"], byName["code-reviewer"]
	if len(k8s.Keywords) == 0 || len(rev.Keywords) == 0 {
		t.Fatal("roles need keywords for auto-matching")
	}
	if k8s.BaselineMinutes() != 30 || rev.BaselineMinutes() != 45 {
		t.Fatalf("baseline minutes: %d %d", k8s.BaselineMinutes(), rev.BaselineMinutes())
	}
	if len(k8s.DelegateWhen) == 0 {
		t.Fatal("k8s-troubleshooter needs delegateWhen signals")
	}
	if (&Role{}).BaselineMinutes() != 30 {
		t.Fatal("default baseline must be 30 minutes")
	}
}
