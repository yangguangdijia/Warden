package roles

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
)

const MaxTemplateBundle = 1 << 20
const bundleSchema = "warden.role-template-bundle/v1"

type Manifest struct {
	Schema  string            `json:"schema"`
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Signer  string            `json:"signer"`
	Files   map[string]string `json:"files"`
}

type VerifiedTemplate struct {
	Manifest Manifest `json:"manifest"`
	Template Template `json:"template"`
}

// VerifyTemplateBundle is read-only. It uses caller-supplied trusted public keys,
// never extracts a path to disk and does not import, publish or sign anything.
func VerifyTemplateBundle(r io.Reader, keys map[string]ed25519.PublicKey) (VerifiedTemplate, error) {
	bad := errors.New("无效或不受信的岗位模板包")
	data, err := io.ReadAll(io.LimitReader(r, MaxTemplateBundle+1))
	if err != nil || len(data) > MaxTemplateBundle {
		return VerifiedTemplate{}, bad
	}
	source := bytes.NewReader(data)
	gz, err := gzip.NewReader(source)
	if err != nil {
		return VerifiedTemplate{}, bad
	}
	defer gz.Close()
	gz.Multistream(false)
	inflated := &io.LimitedReader{R: gz, N: 4*MaxTemplateBundle + 1}
	tr := tar.NewReader(inflated)
	entries := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || h.Typeflag != tar.TypeReg || !slices.Contains([]string{"manifest.json", "manifest.sig", "template.json"}, h.Name) || h.Size < 1 || h.Size > MaxTemplateBundle {
			return VerifiedTemplate{}, bad
		}
		if _, dup := entries[h.Name]; dup {
			return VerifiedTemplate{}, bad
		}
		entries[h.Name], err = io.ReadAll(tr)
		if err != nil {
			return VerifiedTemplate{}, bad
		}
	}
	// Consume the gzip footer and reject trailing archives or non-zero tar padding.
	padding, err := io.ReadAll(inflated)
	if err != nil || inflated.N == 0 || source.Len() != 0 || slices.ContainsFunc(padding, func(b byte) bool { return b != 0 }) || len(entries) != 3 {
		return VerifiedTemplate{}, bad
	}
	var m Manifest
	if DecodeTemplateJSON(entries["manifest.json"], &m) != nil || m.Schema != bundleSchema || len(m.Files) != 1 || !templateID.MatchString(m.Signer) {
		return VerifiedTemplate{}, bad
	}
	pk := keys[m.Signer]
	sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(entries["manifest.sig"])))
	if err != nil || len(pk) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pk, entries["manifest.json"], sig) {
		return VerifiedTemplate{}, bad
	}
	digest := sha256.Sum256(entries["template.json"])
	if m.Files["template.json"] != hex.EncodeToString(digest[:]) {
		return VerifiedTemplate{}, bad
	}
	var t Template
	if DecodeTemplateJSON(entries["template.json"], &t) != nil || t.Role.Name != m.Name || t.Role.Version != m.Version {
		return VerifiedTemplate{}, bad
	}
	if err := t.ValidatePreview(); err != nil {
		return VerifiedTemplate{}, err
	}
	return VerifiedTemplate{Manifest: m, Template: t}, nil
}

// DecodeTemplateJSON rejects ambiguous object keys before decoding into a typed contract.
func DecodeTemplateJSON(data []byte, dst any) error {
	scan := json.NewDecoder(bytes.NewReader(data))
	scan.UseNumber()
	if err := uniqueFields(scan, 0); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func uniqueFields(dec *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			token, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok {
				return errors.New("invalid JSON key")
			}
			key = strings.ToLower(key)
			if seen[key] {
				return errors.New("duplicate JSON key")
			}
			seen[key] = true
			if err := uniqueFields(dec, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for dec.More() {
			if err := uniqueFields(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = dec.Token()
	return err
}

type TemplateDiff struct {
	ToolsAdded        []string `json:"toolsAdded"`
	ToolsRemoved      []string `json:"toolsRemoved"`
	PlaybookChanged   bool     `json:"playbookChanged"`
	BudgetChanged     bool     `json:"budgetChanged"`
	TriggersChanged   bool     `json:"triggersChanged"`
	ParametersChanged bool     `json:"parametersChanged"`
	RequiresNewShadow bool     `json:"requiresNewShadow"`
}

func DiffTemplates(from, to Template) (TemplateDiff, error) {
	if err := from.ValidatePreview(); err != nil {
		return TemplateDiff{}, err
	}
	if err := to.ValidatePreview(); err != nil {
		return TemplateDiff{}, err
	}
	if from.Role.Name != to.Role.Name {
		return TemplateDiff{}, errors.New("只能比较相同岗位")
	}
	if from.Role.Version == to.Role.Version && !equalJSON(from, to) {
		return TemplateDiff{}, errors.New("同一版本不能对应不同模板内容")
	}
	if compareVersions(from.Role.Version, to.Role.Version) > 0 {
		return TemplateDiff{}, errors.New("不支持模板回退预览")
	}
	for _, denied := range from.Role.Deny {
		if !slices.Contains(to.Role.Deny, denied) {
			return TemplateDiff{}, errors.New("新版移除了工具拒绝约束")
		}
	}
	d := TemplateDiff{ToolsAdded: []string{}, ToolsRemoved: []string{}}
	for _, t := range to.Role.Capabilities.Readonly {
		if !slices.Contains(from.Role.Capabilities.Readonly, t) {
			d.ToolsAdded = append(d.ToolsAdded, t)
		}
	}
	for _, t := range from.Role.Capabilities.Readonly {
		if !slices.Contains(to.Role.Capabilities.Readonly, t) {
			d.ToolsRemoved = append(d.ToolsRemoved, t)
		}
	}
	d.PlaybookChanged = !equalJSON(from.Role.Playbook, to.Role.Playbook)
	d.BudgetChanged = from.Role.Budget != to.Role.Budget
	d.TriggersChanged = !equalJSON(from.Triggers, to.Triggers)
	d.ParametersChanged = !equalJSON(from.Params, to.Params)
	d.RequiresNewShadow = from.Role.Version != to.Role.Version
	return d, nil
}

func compareVersions(from, to string) int {
	a, b := strings.Split(from, "."), strings.Split(to, ".")
	for i := range a {
		x, _ := strconv.ParseUint(a[i], 10, 32)
		y, _ := strconv.ParseUint(b[i], 10, 32)
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

func equalJSON(a, b any) bool {
	x, ex := json.Marshal(a)
	y, ey := json.Marshal(b)
	return ex == nil && ey == nil && bytes.Equal(x, y)
}
