package modelgw

import (
	"encoding/json"
	"errors"
	"math"
)

const defaultBudgetMaxTokens = 4096

// estimateBudgetMicro rounds up to the ledger's millionth-of-CNY precision.
// JSON bytes plus a fixed allowance per message bounds ordinary text tokenization,
// but provider-specific token accounting must still be verified against invoices.
func estimateBudgetMicro(req Request, p Provider) (int64, error) {
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = defaultBudgetMaxTokens
	}
	in := float64(estimateInputTokens(req))
	amount := math.Ceil(in*p.PriceIn + float64(maxTokens)*p.PriceOut)
	if math.IsNaN(amount) || math.IsInf(amount, 0) || amount < 0 || amount > float64(math.MaxInt64/2) {
		return 0, errors.New("invalid model reservation estimate")
	}
	return int64(amount), nil
}

// estimateInputTokens bounds input tokens by message JSON bytes plus a fixed allowance per message.
func estimateInputTokens(req Request) int {
	b, _ := json.Marshal(req.Messages)
	return len(b) + 256*len(req.Messages) + 1024
}
