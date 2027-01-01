package modelgw

import (
	"errors"
	"time"
)

type ModelCostAccount struct {
	ID         string
	Recorded   ModelCostTotals
	LimitMicro *int64
}

// Supply the union of the team's rows and the Bot's rows, not just their
// intersection. Recorded holds must exclude reservations expired at AsOf.
type ModelCostSnapshot struct {
	Month        string
	AsOf         time.Time
	Team         ModelCostAccount
	Bot          ModelCostAccount
	Reservations []ModelCostReservation
	Usage        []ModelCostUsage
}

type ModelCostPreview struct {
	Report             ModelCostReport
	TeamRemainingMicro *int64
	BotRemainingMicro  *int64
	RemainingMicro     *int64
	Fits               bool
}

func (a ModelCostAccount) valid() bool {
	return costID(a.ID) && a.Recorded.SpentMicro >= 0 && a.Recorded.HeldMicro >= 0 &&
		(a.LimitMicro == nil || *a.LimitMicro >= 0)
}

func (a ModelCostAccount) remaining() *int64 {
	if a.LimitMicro == nil {
		return nil
	}
	left := max(int64(0), *a.LimitMicro-a.Recorded.SpentMicro-a.Recorded.HeldMicro)
	return &left
}

// PreviewModelCost evaluates synthetic monthly facts only. Fits is not an
// authorization or a reservation and must not replace Gateway.ReserveBudget.
func PreviewModelCost(s ModelCostSnapshot, estimateMicro int64) (ModelCostPreview, error) {
	if _, err := time.Parse("2006-01", s.Month); err != nil || s.AsOf.IsZero() ||
		s.Month > s.AsOf.Format("2006-01") || !s.Team.valid() || !s.Bot.valid() || estimateMicro < 0 {
		return ModelCostPreview{}, errors.New("invalid model cost snapshot or estimate")
	}
	report, err := s.reconcile()
	if err != nil {
		return ModelCostPreview{}, err
	}

	team, bot := s.Team.remaining(), s.Bot.remaining()
	remaining := team
	if remaining == nil || (bot != nil && *bot < *remaining) {
		remaining = bot
	}
	return ModelCostPreview{
		Report:             report,
		TeamRemainingMicro: team,
		BotRemainingMicro:  bot,
		RemainingMicro:     remaining,
		Fits:               remaining == nil || (*remaining > 0 && estimateMicro <= *remaining),
	}, nil
}
