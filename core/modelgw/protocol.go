package modelgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Supported wire protocols. An empty Provider.Protocol means ProtocolOpenAI so
// configurations written before protocols existed keep working unchanged.
const (
	ProtocolOpenAI    = "openai"
	ProtocolAnthropic = "anthropic"
	ProtocolGemini    = "gemini"
	ProtocolAzure     = "azure"
	ProtocolOllama    = "ollama"
)

// Protocols lists every supported protocol.
var Protocols = []string{ProtocolOpenAI, ProtocolAnthropic, ProtocolGemini, ProtocolAzure, ProtocolOllama}

// DefaultAnthropicVersion is sent as anthropic-version unless Provider.APIVersion overrides it.
const DefaultAnthropicVersion = "2023-06-01"

// ProtocolName returns the effective protocol, defaulting to openai.
func (p Provider) ProtocolName() string {
	s := strings.ToLower(strings.TrimSpace(p.Protocol))
	if s == "" {
		return ProtocolOpenAI
	}
	return s
}

// KnownProtocol reports whether s (case-insensitive, empty = openai) is supported.
func KnownProtocol(s string) bool {
	s = Provider{Protocol: s}.ProtocolName()
	for _, p := range Protocols {
		if p == s {
			return true
		}
	}
	return false
}

// KeyRequired reports whether the protocol normally needs an API key.
func KeyRequired(protocol string) bool {
	return Provider{Protocol: protocol}.ProtocolName() != ProtocolOllama
}

// KeyRequiredFor reports whether a provider must carry an API key: ollama never does,
// and an openai-compatible server on a loopback or private address (vLLM, LM Studio,
// in-cluster services) may run without one. Every other provider needs a key.
func KeyRequiredFor(p Provider) bool {
	switch p.ProtocolName() {
	case ProtocolOllama:
		return false
	case ProtocolOpenAI:
		return !IsPrivateBaseURL(p.BaseURL)
	}
	return true
}

var privateNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, cidr := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128"} {
		_, n, _ := net.ParseCIDR(cidr)
		out = append(out, n)
	}
	return out
}()

// IsPrivateBaseURL reports whether rawURL points at localhost, a loopback or RFC 1918
// address, or a Kubernetes service name (*.svc, *.cluster.local). Only the literal host
// is inspected; no DNS lookup is made.
func IsPrivateBaseURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".cluster.local") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range privateNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// KeyReusable reports whether next may keep saved's API key when next carries none:
// the saved provider must have a key, the protocol and base URL (ignoring a trailing
// slash) must be unchanged, and ollama never inherits a key. The same rule governs
// saving a configuration and borrowing a key for /api/models/test and /list.
func KeyReusable(saved, next Provider) bool {
	if saved.APIKey == "" || next.ProtocolName() == ProtocolOllama {
		return false
	}
	return saved.ProtocolName() == next.ProtocolName() &&
		strings.TrimRight(strings.TrimSpace(saved.BaseURL), "/") == strings.TrimRight(strings.TrimSpace(next.BaseURL), "/")
}

// reservedHeaders may never be set through Provider.Headers: they carry credentials
// or are owned by the transport.
var reservedHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "x-api-key": true, "api-key": true, "x-goog-api-key": true,
	"anthropic-version": true, "host": true, "content-length": true, "content-type": true, "transfer-encoding": true,
	"connection": true, "keep-alive": true, "te": true, "trailer": true, "upgrade": true, "expect": true, "cookie": true,
}

// Header names that look like credentials are refused too: secrets belong in apiKey,
// which is encrypted and never shown, whereas headers are displayed to readers.
var secretHeaderWords = []string{"auth", "key", "token", "secret", "password", "cookie", "session"}

var (
	headerNameRE = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	apiVersionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.\-]{0,63}$`)
	deploymentRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._\-]{0,127}$`)
)

func validateHeaders(h map[string]string) error {
	if len(h) > 20 {
		return errors.New("额外请求头最多 20 个")
	}
	for k, v := range h {
		if len(k) > 64 || !headerNameRE.MatchString(k) {
			return errors.New("额外请求头名称不合法")
		}
		lk := strings.ToLower(k)
		if reservedHeaders[lk] {
			return fmt.Errorf("额外请求头 %s 由网关管理，不能覆盖", k)
		}
		for _, w := range secretHeaderWords {
			if strings.Contains(lk, w) {
				return fmt.Errorf("额外请求头 %s 疑似凭据，请把密钥填在 apiKey 中", k)
			}
		}
		if len(v) > 1024 || strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("额外请求头 %s 的值不合法", k)
		}
	}
	return nil
}

// validateProtocol checks the protocol-specific fields. Messages never contain values.
func validateProtocol(p *Provider) error {
	p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
	p.APIVersion = strings.TrimSpace(p.APIVersion)
	p.Deployment = strings.TrimSpace(p.Deployment)
	if !KnownProtocol(p.Protocol) {
		return errors.New("不支持的协议，可选 openai|anthropic|gemini|azure|ollama")
	}
	if p.APIVersion != "" && !apiVersionRE.MatchString(p.APIVersion) {
		return errors.New("apiVersion 格式不合法")
	}
	if p.Deployment != "" && !deploymentRE.MatchString(p.Deployment) {
		return errors.New("deployment 格式不合法")
	}
	if p.ProtocolName() == ProtocolAzure && (p.Deployment == "" || p.APIVersion == "") {
		return errors.New("Azure OpenAI 需要 deployment 和 apiVersion")
	}
	return validateHeaders(p.Headers)
}

// ValidateProvider validates one provider exactly as a saved configuration would.
func ValidateProvider(p Provider) (Provider, error) {
	out, err := validateProviders([]Provider{p})
	if err != nil {
		return Provider{}, err
	}
	return out[0], nil
}

// ProviderError is a non-2xx provider answer; Message is a short redacted summary.
type ProviderError struct {
	Status  int
	Message string
}

func (e *ProviderError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
}

func newHTTPClient(timeout time.Duration) *http.Client {
	// Redirects are not followed: custom auth headers (x-api-key, api-key) would be replayed to the new host.
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// redact removes the provider's secrets from text that may be shown to users.
func redact(p Provider, s string) string {
	secrets := []string{p.APIKey}
	for _, v := range p.Headers {
		secrets = append(secrets, v)
	}
	for _, sec := range secrets {
		if len(sec) >= 4 {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	return s
}

// errorSummary extracts a provider's error message from common error envelopes.
func errorSummary(p Provider, data []byte) string {
	var env struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
		Detail  string          `json:"detail"`
	}
	var msg string
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(trimmed, &arr) == nil && len(arr) > 0 {
			trimmed = arr[0]
		}
	}
	if json.Unmarshal(trimmed, &env) == nil {
		var s string
		var obj struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		}
		switch {
		case len(env.Error) > 0 && json.Unmarshal(env.Error, &s) == nil:
			msg = s
		case len(env.Error) > 0 && json.Unmarshal(env.Error, &obj) == nil && (obj.Message != "" || obj.Type != ""):
			msg = obj.Message
			if msg == "" {
				msg = obj.Type
			}
		case env.Message != "":
			msg = env.Message
		case env.Detail != "":
			msg = env.Detail
		}
	}
	msg = strings.Join(strings.Fields(redact(p, msg)), " ")
	if utf8.RuneCountInString(msg) > 200 {
		msg = string([]rune(msg)[:200]) + "…"
	}
	return msg
}

func trimBase(p Provider) string { return strings.TrimRight(strings.TrimSpace(p.BaseURL), "/") }

func chatEndpoint(p Provider) string {
	base := trimBase(p)
	switch p.ProtocolName() {
	case ProtocolAnthropic:
		return base + "/messages"
	case ProtocolGemini:
		return base + "/models/" + url.PathEscape(strings.TrimPrefix(p.Model, "models/")) + ":generateContent"
	case ProtocolAzure:
		return base + "/openai/deployments/" + url.PathEscape(p.Deployment) + "/chat/completions?api-version=" + url.QueryEscape(p.APIVersion)
	case ProtocolOllama:
		return base + "/api/chat"
	default:
		return base + "/chat/completions"
	}
}

func listEndpoint(p Provider) string {
	base := trimBase(p)
	switch p.ProtocolName() {
	case ProtocolGemini:
		return base + "/models?pageSize=1000"
	case ProtocolAzure:
		return base + "/openai/models?api-version=" + url.QueryEscape(p.APIVersion)
	case ProtocolOllama:
		return base + "/api/tags"
	case ProtocolAnthropic:
		return base + "/models?limit=1000"
	default:
		return base + "/models"
	}
}

func setHeaders(h http.Header, p Provider, hasBody bool) {
	for k, v := range p.Headers {
		h.Set(k, v)
	}
	if hasBody {
		h.Set("Content-Type", "application/json")
	}
	switch p.ProtocolName() {
	case ProtocolAnthropic:
		v := p.APIVersion
		if v == "" {
			v = DefaultAnthropicVersion
		}
		h.Set("anthropic-version", v)
		if p.APIKey != "" {
			h.Set("x-api-key", p.APIKey)
		}
	case ProtocolGemini:
		if p.APIKey != "" {
			h.Set("x-goog-api-key", p.APIKey)
		}
	case ProtocolAzure:
		if p.APIKey != "" {
			h.Set("api-key", p.APIKey)
		}
	default: // openai, ollama (behind an authenticating proxy)
		if p.APIKey != "" {
			h.Set("Authorization", "Bearer "+p.APIKey)
		}
	}
}

type textPart struct {
	Text string `json:"text"`
}
type geminiContent struct {
	Role  string     `json:"role,omitempty"`
	Parts []textPart `json:"parts"`
}

const jsonInstruction = "Respond with a single valid JSON object only."

// splitSystem separates system prompts and merges consecutive turns of the same role,
// which Anthropic and Gemini require to alternate.
func splitSystem(msgs []Message, assistantRole string) (string, []Message) {
	var system []string
	var out []Message
	for _, m := range msgs {
		if m.Role == "system" {
			system = append(system, m.Content)
			continue
		}
		role := "user"
		if m.Role == "assistant" {
			role = assistantRole
		}
		if n := len(out); n > 0 && out[n-1].Role == role {
			out[n-1].Content += "\n\n" + m.Content
			continue
		}
		out = append(out, Message{Role: role, Content: m.Content})
	}
	return strings.Join(system, "\n\n"), out
}

func chatBody(p Provider, req Request) map[string]any {
	maxTokens := req.MaxTokens
	switch p.ProtocolName() {
	case ProtocolAnthropic:
		if maxTokens <= 0 {
			maxTokens = defaultBudgetMaxTokens
		}
		system, msgs := splitSystem(req.Messages, "assistant")
		if req.JSON {
			system = strings.TrimSpace(system + "\n\n" + jsonInstruction)
		}
		body := map[string]any{"model": p.Model, "messages": msgs, "max_tokens": maxTokens, "temperature": 0}
		if system != "" {
			body["system"] = system
		}
		return body
	case ProtocolGemini:
		system, msgs := splitSystem(req.Messages, "model")
		contents := make([]geminiContent, 0, len(msgs))
		for _, m := range msgs {
			contents = append(contents, geminiContent{Role: m.Role, Parts: []textPart{{m.Content}}})
		}
		gen := map[string]any{"temperature": 0}
		if maxTokens > 0 {
			gen["maxOutputTokens"] = maxTokens
		}
		if req.JSON {
			gen["responseMimeType"] = "application/json"
		}
		body := map[string]any{"contents": contents, "generationConfig": gen}
		if system != "" {
			body["systemInstruction"] = geminiContent{Parts: []textPart{{system}}}
		}
		return body
	case ProtocolOllama:
		opts := map[string]any{"temperature": 0}
		if maxTokens > 0 {
			opts["num_predict"] = maxTokens
		}
		body := map[string]any{"model": p.Model, "messages": req.Messages, "stream": false, "options": opts}
		if req.JSON {
			body["format"] = "json"
		}
		return body
	default: // openai, azure
		body := map[string]any{"model": p.Model, "messages": req.Messages, "temperature": 0}
		if maxTokens > 0 {
			body["max_tokens"] = maxTokens
		}
		if req.JSON {
			body["response_format"] = map[string]string{"type": "json_object"}
		}
		return body
	}
}

var errInvalidResponse = errors.New("invalid provider response")

// parseChat returns content and token usage; usage is zero when the provider omits it.
func parseChat(p Provider, data []byte) (string, int, int, error) {
	switch p.ProtocolName() {
	case ProtocolAnthropic:
		var out struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Usage struct {
				In          int `json:"input_tokens"`
				Out         int `json:"output_tokens"`
				CacheCreate int `json:"cache_creation_input_tokens"`
				CacheRead   int `json:"cache_read_input_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(data, &out) != nil || out.Content == nil {
			return "", 0, 0, errInvalidResponse
		}
		var sb strings.Builder
		for _, c := range out.Content {
			if c.Type == "text" {
				sb.WriteString(c.Text)
			}
		}
		return sb.String(), out.Usage.In + out.Usage.CacheCreate + out.Usage.CacheRead, out.Usage.Out, nil
	case ProtocolGemini:
		var out struct {
			Candidates []struct {
				Content geminiContent `json:"content"`
			} `json:"candidates"`
			Usage struct {
				Prompt   int `json:"promptTokenCount"`
				Output   int `json:"candidatesTokenCount"`
				Thoughts int `json:"thoughtsTokenCount"`
			} `json:"usageMetadata"`
		}
		if json.Unmarshal(data, &out) != nil || len(out.Candidates) == 0 {
			return "", 0, 0, errInvalidResponse
		}
		var sb strings.Builder
		for _, part := range out.Candidates[0].Content.Parts {
			sb.WriteString(part.Text)
		}
		return sb.String(), out.Usage.Prompt, out.Usage.Output + out.Usage.Thoughts, nil
	case ProtocolOllama:
		var out struct {
			Message    *Message `json:"message"`
			PromptEval int      `json:"prompt_eval_count"`
			Eval       int      `json:"eval_count"`
		}
		if json.Unmarshal(data, &out) != nil || out.Message == nil {
			return "", 0, 0, errInvalidResponse
		}
		return out.Message.Content, out.PromptEval, out.Eval, nil
	default:
		var out struct {
			Choices []struct {
				Message Message `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(data, &out) != nil || len(out.Choices) == 0 {
			return "", 0, 0, errInvalidResponse
		}
		return out.Choices[0].Message.Content, out.Usage.PromptTokens, out.Usage.CompletionTokens, nil
	}
}

func parseModelList(p Provider, data []byte) ([]string, error) {
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errInvalidResponse
	}
	seen := map[string]bool{}
	var names []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if p.ProtocolName() == ProtocolGemini {
			s = strings.TrimPrefix(s, "models/")
		}
		if s != "" && !seen[s] {
			seen[s] = true
			names = append(names, s)
		}
	}
	for _, d := range out.Data {
		add(d.ID)
	}
	for _, m := range out.Models {
		add(m.Name)
	}
	sort.Strings(names)
	return names, nil
}

// send performs one HTTP exchange and returns the body of a 2xx answer.
func send(ctx context.Context, client *http.Client, p Provider, method, endpoint string, body []byte) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	hreq, err := http.NewRequestWithContext(ctx, method, endpoint, rd)
	if err != nil {
		return nil, errors.New("invalid provider URL")
	}
	setHeaders(hreq.Header, p, body != nil)
	resp, err := client.Do(hreq)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var timeout interface{ Timeout() bool }
		if errors.As(err, &timeout) && timeout.Timeout() {
			return nil, context.DeadlineExceeded
		}
		return nil, errors.New("provider transport error")
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	closeErr := resp.Body.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.New("provider response read failed")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &ProviderError{Status: resp.StatusCode, Message: errorSummary(p, data)}
	}
	return data, nil
}

// callProvider retries only known retryable failures, not ambiguous transport outcomes.
func callProvider(ctx context.Context, client *http.Client, p Provider, req Request, attempts int) (*Response, error) {
	b, err := json.Marshal(chatBody(p, req))
	if err != nil {
		return nil, err
	}
	endpoint := chatEndpoint(p)
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := send(ctx, client, p, http.MethodPost, endpoint, b)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !canFailover(failureClass(err)) {
				return nil, err
			}
			lastErr = err
			if attempt+1 < attempts {
				timer := time.NewTimer(time.Duration(attempt+1) * 500 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				case <-timer.C:
				}
			}
			continue
		}
		content, in, out, err := parseChat(p, data)
		if err != nil {
			return nil, err
		}
		return &Response{Content: content, Provider: p.Name, Model: p.Model, Tier: p.Tier, TokensIn: in, TokensOut: out}, nil
	}
	return nil, lastErr
}

// TestResult is the outcome of a connectivity test. It never contains credentials.
type TestResult struct {
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latencyMs"`
	Protocol  string `json:"protocol"`
	Model     string `json:"model"`
	Reply     string `json:"reply,omitempty"`
	TokensIn  int    `json:"tokensIn"`
	TokensOut int    `json:"tokensOut"`
	Error     string `json:"error,omitempty"`
}

// TestTimeout bounds TestProvider and ListModels.
const TestTimeout = 15 * time.Second

func probeClient(p Provider) *http.Client {
	if p.Network == NetworkPrivate {
		return privateHTTPClient(TestTimeout)
	}
	return newHTTPClient(TestTimeout)
}

// TestProvider sends one very short chat request (single attempt, 15s timeout).
func TestProvider(ctx context.Context, p Provider) TestResult {
	res := TestResult{Protocol: p.ProtocolName(), Model: p.Model}
	ctx, cancel := context.WithTimeout(ctx, TestTimeout)
	defer cancel()
	start := time.Now()
	r, err := callProvider(ctx, probeClient(p), p, Request{MaxTokens: 16, Messages: []Message{{Role: "user", Content: "ping, reply with: ok"}}}, 1)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			res.Error = "请求超时（15 秒）"
		} else {
			res.Error = redact(p, err.Error())
		}
		return res
	}
	res.OK = true
	res.TokensIn, res.TokensOut = r.TokensIn, r.TokensOut
	reply := strings.TrimSpace(redact(p, r.Content))
	if utf8.RuneCountInString(reply) > 100 {
		reply = string([]rune(reply)[:100]) + "…"
	}
	res.Reply = reply
	return res
}

// ListModels calls the protocol's model listing endpoint (15s timeout).
func ListModels(ctx context.Context, p Provider) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, TestTimeout)
	defer cancel()
	data, err := send(ctx, probeClient(p), p, http.MethodGet, listEndpoint(p), nil)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.New("请求超时（15 秒）")
		}
		return nil, errors.New(redact(p, err.Error()))
	}
	return parseModelList(p, data)
}
