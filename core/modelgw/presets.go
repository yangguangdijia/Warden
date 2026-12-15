package modelgw

// Preset describes a well-known vendor to prefill the configuration form.
// Models are suggestions only: any model name may be entered. Prices are never
// preset because they change often and differ per contract; operators enter them.
type Preset struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Protocol    string   `json:"protocol"`
	BaseURL     string   `json:"baseURL"`
	APIVersion  string   `json:"apiVersion,omitempty"`
	Models      []string `json:"models"`
	RequiresKey bool     `json:"requiresKey"`
	DocsURL     string   `json:"docsURL"`
	Note        string   `json:"note,omitempty"`
}

var presets = []Preset{
	{ID: "openai", Name: "OpenAI", Protocol: ProtocolOpenAI, BaseURL: "https://api.openai.com/v1", Models: []string{"gpt-4.1", "gpt-4.1-mini", "gpt-4o", "gpt-4o-mini", "o4-mini"}, RequiresKey: true, DocsURL: "https://platform.openai.com/docs/api-reference/chat"},
	{ID: "anthropic", Name: "Anthropic Claude", Protocol: ProtocolAnthropic, BaseURL: "https://api.anthropic.com/v1", Models: []string{"claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"}, RequiresKey: true, DocsURL: "https://docs.anthropic.com/en/api/messages"},
	{ID: "gemini", Name: "Google Gemini", Protocol: ProtocolGemini, BaseURL: "https://generativelanguage.googleapis.com/v1beta", Models: []string{"gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.5-flash-lite"}, RequiresKey: true, DocsURL: "https://ai.google.dev/api/generate-content"},
	{ID: "azure", Name: "Azure OpenAI", Protocol: ProtocolAzure, BaseURL: "https://YOUR-RESOURCE.openai.azure.com", APIVersion: "2024-10-21", Models: []string{"gpt-4o", "gpt-4o-mini", "gpt-4.1"}, RequiresKey: true, DocsURL: "https://learn.microsoft.com/azure/ai-services/openai/reference", Note: "把 YOUR-RESOURCE 换成资源名，并填写部署名（deployment）"},
	{ID: "deepseek", Name: "DeepSeek 深度求索", Protocol: ProtocolOpenAI, BaseURL: "https://api.deepseek.com/v1", Models: []string{"deepseek-chat", "deepseek-reasoner"}, RequiresKey: true, DocsURL: "https://api-docs.deepseek.com/zh-cn/"},
	{ID: "dashscope", Name: "通义千问（阿里云百炼）", Protocol: ProtocolOpenAI, BaseURL: "https://dashscope.aliyuncs.com/compatible-mode/v1", Models: []string{"qwen-max", "qwen-plus", "qwen-turbo", "qwen3-coder-plus"}, RequiresKey: true, DocsURL: "https://help.aliyun.com/zh/model-studio/compatibility-of-openai-with-dashscope"},
	{ID: "zhipu", Name: "智谱 GLM", Protocol: ProtocolOpenAI, BaseURL: "https://open.bigmodel.cn/api/paas/v4", Models: []string{"glm-4.6", "glm-4.5-air", "glm-4-flash"}, RequiresKey: true, DocsURL: "https://docs.bigmodel.cn/"},
	{ID: "moonshot", Name: "月之暗面 Kimi", Protocol: ProtocolOpenAI, BaseURL: "https://api.moonshot.cn/v1", Models: []string{"kimi-k2-0905-preview", "moonshot-v1-8k", "moonshot-v1-32k"}, RequiresKey: true, DocsURL: "https://platform.moonshot.cn/docs"},
	{ID: "doubao", Name: "豆包（火山方舟）", Protocol: ProtocolOpenAI, BaseURL: "https://ark.cn-beijing.volces.com/api/v3", Models: []string{"doubao-seed-1-6-250615", "doubao-1-5-pro-32k-250115"}, RequiresKey: true, DocsURL: "https://www.volcengine.com/docs/82379", Note: "模型名也可填推理接入点 ID（ep-...）"},
	{ID: "minimax", Name: "MiniMax", Protocol: ProtocolOpenAI, BaseURL: "https://api.minimaxi.com/v1", Models: []string{"MiniMax-M2", "MiniMax-Text-01"}, RequiresKey: true, DocsURL: "https://platform.minimaxi.com/document"},
	{ID: "baichuan", Name: "百川智能", Protocol: ProtocolOpenAI, BaseURL: "https://api.baichuan-ai.com/v1", Models: []string{"Baichuan4-Turbo", "Baichuan4-Air", "Baichuan3-Turbo"}, RequiresKey: true, DocsURL: "https://platform.baichuan-ai.com/docs/api"},
	{ID: "lingyiwanwu", Name: "零一万物", Protocol: ProtocolOpenAI, BaseURL: "https://api.lingyiwanwu.com/v1", Models: []string{"yi-lightning", "yi-large"}, RequiresKey: true, DocsURL: "https://platform.lingyiwanwu.com/docs"},
	{ID: "siliconflow", Name: "硅基流动 SiliconFlow", Protocol: ProtocolOpenAI, BaseURL: "https://api.siliconflow.cn/v1", Models: []string{"deepseek-ai/DeepSeek-V3", "Qwen/Qwen2.5-72B-Instruct", "THUDM/glm-4-9b-chat"}, RequiresKey: true, DocsURL: "https://docs.siliconflow.cn/"},
	{ID: "openrouter", Name: "OpenRouter", Protocol: ProtocolOpenAI, BaseURL: "https://openrouter.ai/api/v1", Models: []string{"openai/gpt-4o-mini", "anthropic/claude-sonnet-4.5", "google/gemini-2.5-flash"}, RequiresKey: true, DocsURL: "https://openrouter.ai/docs"},
	{ID: "xai", Name: "xAI Grok", Protocol: ProtocolOpenAI, BaseURL: "https://api.x.ai/v1", Models: []string{"grok-4", "grok-3-mini"}, RequiresKey: true, DocsURL: "https://docs.x.ai/"},
	{ID: "mistral", Name: "Mistral AI", Protocol: ProtocolOpenAI, BaseURL: "https://api.mistral.ai/v1", Models: []string{"mistral-large-latest", "mistral-small-latest", "codestral-latest"}, RequiresKey: true, DocsURL: "https://docs.mistral.ai/api/"},
	{ID: "groq", Name: "Groq", Protocol: ProtocolOpenAI, BaseURL: "https://api.groq.com/openai/v1", Models: []string{"llama-3.3-70b-versatile", "llama-3.1-8b-instant"}, RequiresKey: true, DocsURL: "https://console.groq.com/docs/openai"},
	{ID: "vllm", Name: "vLLM（自部署）", Protocol: ProtocolOpenAI, BaseURL: "http://localhost:8000/v1", Models: []string{"Qwen/Qwen2.5-7B-Instruct"}, RequiresKey: false, DocsURL: "https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html", Note: "本机或内网地址（localhost、10/8、172.16/12、192.168/16、*.svc、*.cluster.local）可不填 apiKey；启用 --api-key 或部署在公网时须填写"},
	{ID: "lmstudio", Name: "LM Studio（本地）", Protocol: ProtocolOpenAI, BaseURL: "http://localhost:1234/v1", Models: []string{"qwen2.5-7b-instruct"}, RequiresKey: false, DocsURL: "https://lmstudio.ai/docs/app/api/endpoints/openai", Note: "本机或内网地址可不填 apiKey；经公网地址访问时须填写"},
	{ID: "ollama", Name: "Ollama（本地）", Protocol: ProtocolOllama, BaseURL: "http://localhost:11434", Models: []string{"qwen2.5", "llama3.1", "deepseek-r1"}, RequiresKey: false, DocsURL: "https://github.com/ollama/ollama/blob/main/docs/api.md"},
}

// Presets returns a copy of the vendor catalog.
func Presets() []Preset {
	out := make([]Preset, len(presets))
	for i, p := range presets {
		p.Models = append([]string(nil), p.Models...)
		out[i] = p
	}
	return out
}
