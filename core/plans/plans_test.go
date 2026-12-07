package plans

import (
	"strings"
	"testing"
	"time"
)

func TestDraftBoundaries(test *testing.T) {
	details := Details{Input: "  核对汇总  ", Target: " ", Environment: " 演练 "}
	if err := details.normalize(); err != nil || details.Input != "核对汇总" || details.Environment != "演练" {
		test.Fatalf("normalized details: %+v, %v", details, err)
	}
	draft := Draft{Details: details}
	if questions := draft.questions(); len(questions) != 1 || questions[0] != "本次需求的具体目标是什么？" {
		test.Fatalf("missing target must not be inferred: %v", questions)
	}
	for _, invalid := range []Details{{}, {Input: strings.Repeat("字", 4001)}, {Input: "x", Environment: strings.Repeat("环", 129)},
		{Input: "x", Target: strings.Repeat("目", 257)}, {Input: "x\x00"}} {
		if invalid.normalize() == nil {
			test.Errorf("accepted invalid length or NUL")
		}
	}
	for _, invalid := range []string{"", "a b", strings.Repeat("n", 97)} {
		if checkKey(invalid) == nil {
			test.Errorf("accepted invalid key of length %d", len(invalid))
		}
	}
	expiry := time.Unix(1670000000, 0).UTC()
	first, err := digestOf("request", "plan", "user", 1, expiry, draft)
	if err != nil || len(first) != 64 {
		test.Fatalf("digest %q: %v", first, err)
	}
	for _, diff := range [][]any{{"request", "plan", "user", 2, expiry, draft}, {"request", "other", "user", 1, expiry, draft},
		{"request", "plan", "user", 1, expiry.Add(time.Second), draft}, {"request", "plan", "user", 1, expiry, Draft{BotVersion: 2}}} {
		digest, err := digestOf(diff...)
		if err != nil || first == digest {
			test.Errorf("revision digest failed to bind changed snapshot: %v", err)
		}
	}
}
