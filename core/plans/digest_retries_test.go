package plans

import "testing"

func TestGrantOptionsDigestMaxStepRetries(t *testing.T) {
	two, three := 2, 3
	base, err := GrantOptionsDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	def, _ := GrantOptionsDigest(&GrantOptions{MaxStepRetries: &two})
	if def != base {
		t.Fatal("explicit default retries must digest like the default")
	}
	other, _ := GrantOptionsDigest(&GrantOptions{MaxStepRetries: &three})
	if other == base {
		t.Fatal("a non-default retry budget must change the options digest")
	}
}
