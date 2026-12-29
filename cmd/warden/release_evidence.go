package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/yangguangdijia/warden/core/releasegate"
)

func runReleaseEvidence(args []string, out io.Writer) error {
	if len(args) != 1 || args[0] != "inspect" {
		return errors.New("用法: warden release-evidence inspect")
	}
	path := os.Getenv(releasegate.EvidenceFileEnv)
	if path == "" {
		return errors.New("未设置 WARDEN_RELEASE_EVIDENCE_FILE")
	}
	bundle, err := releasegate.Load(path)
	if err != nil {
		return err
	}
	now := time.Now()
	decisions := make([]releasegate.Decision, 0, len(bundle.Results))
	for _, result := range bundle.Results {
		decisions = append(decisions, bundle.Decide(result.Subject, now))
	}
	return json.NewEncoder(out).Encode(map[string]any{"schema": bundle.Schema, "mode": "evidence-only", "decisions": decisions})
}
