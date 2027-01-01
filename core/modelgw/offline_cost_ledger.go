package modelgw

import (
	"errors"
	"math"
	"strings"
	"time"
)

var ErrModelCostMismatch = errors.New("model usage and reservations do not reconcile")

// Attribution belongs to the original reservation, not to today's team membership.
type ModelCostKey struct {
	Month       string
	Team        string
	BotID       string
	RequesterID string
	PlanID      string
	Role        ModelRole
}

type ModelCostReservation struct {
	ID            string
	Key           ModelCostKey
	Status        string
	ReservedMicro int64
	ActualMicro   *int64
	ExpiresAt     time.Time
}

type ModelCostUsage struct {
	ReservationID string
	Key           ModelCostKey
	CostMicro     int64
}

type ModelCostTotals struct {
	SpentMicro int64
	HeldMicro  int64
}

type ModelCostReport struct {
	Team        ModelCostTotals
	Bot         ModelCostTotals
	ByBot       map[string]ModelCostTotals
	ByRequester map[string]ModelCostTotals
	ByPlan      map[string]ModelCostTotals
	ByRole      map[ModelRole]ModelCostTotals
}

func costID(id string) bool {
	return id != "" && strings.TrimSpace(id) == id
}

func (k ModelCostKey) valid() bool {
	return costID(k.Team) && costID(k.BotID) && costID(k.RequesterID) &&
		(k.PlanID == "" || costID(k.PlanID)) && validRole(k.Role)
}

func (t *ModelCostTotals) add(delta ModelCostTotals) error {
	if delta.SpentMicro > math.MaxInt64-t.SpentMicro-t.HeldMicro ||
		delta.HeldMicro > math.MaxInt64-t.SpentMicro-t.HeldMicro-delta.SpentMicro {
		return errors.New("model cost total overflow")
	}
	t.SpentMicro += delta.SpentMicro
	t.HeldMicro += delta.HeldMicro
	return nil
}

func (s *ModelCostSnapshot) reconcile() (ModelCostReport, error) {
	usage := make(map[string]ModelCostUsage, len(s.Usage))
	for _, row := range s.Usage {
		if _, exists := usage[row.ReservationID]; exists || !costID(row.ReservationID) || row.CostMicro < 0 {
			return ModelCostReport{}, ErrModelCostMismatch
		}
		usage[row.ReservationID] = row
	}

	report := ModelCostReport{
		ByBot:       make(map[string]ModelCostTotals),
		ByRequester: make(map[string]ModelCostTotals),
		ByPlan:      make(map[string]ModelCostTotals),
		ByRole:      make(map[ModelRole]ModelCostTotals),
	}
	seen := make(map[string]bool, len(s.Reservations))
	for _, r := range s.Reservations {
		k := r.Key
		if !costID(r.ID) || seen[r.ID] || !k.valid() || k.Month != s.Month ||
			(k.Team != s.Team.ID && k.BotID != s.Bot.ID) || r.ReservedMicro < 0 {
			return ModelCostReport{}, ErrModelCostMismatch
		}
		seen[r.ID] = true
		var delta ModelCostTotals
		row, charged := usage[r.ID]
		switch r.Status {
		case "settled":
			if r.ActualMicro == nil || !charged || row.Key != k || row.CostMicro != *r.ActualMicro {
				return ModelCostReport{}, ErrModelCostMismatch
			}
			// A late settlement is still spend in the reservation's accounting month.
			delta.SpentMicro = row.CostMicro
			delete(usage, r.ID)
		case "reserved", "released":
			if charged || r.ActualMicro != nil || (r.Status == "reserved" && r.ExpiresAt.IsZero()) {
				return ModelCostReport{}, ErrModelCostMismatch
			}
			if r.Status == "released" || !r.ExpiresAt.After(s.AsOf) {
				continue
			}
			delta.HeldMicro = r.ReservedMicro
		default:
			return ModelCostReport{}, ErrModelCostMismatch
		}
		if k.BotID == s.Bot.ID {
			if err := report.Bot.add(delta); err != nil {
				return ModelCostReport{}, err
			}
		}
		if k.Team == s.Team.ID {
			if err := report.Team.add(delta); err != nil {
				return ModelCostReport{}, err
			}
			// Each breakdown is a subset of the checked team total.
			addCostGroup(report.ByBot, k.BotID, delta)
			addCostGroup(report.ByRequester, k.RequesterID, delta)
			addCostGroup(report.ByPlan, k.PlanID, delta)
			addCostGroup(report.ByRole, k.Role, delta)
		}
	}
	if len(usage) != 0 || report.Team != s.Team.Recorded || report.Bot != s.Bot.Recorded {
		return ModelCostReport{}, ErrModelCostMismatch
	}
	return report, nil
}

func addCostGroup[K comparable](groups map[K]ModelCostTotals, key K, delta ModelCostTotals) {
	total := groups[key]
	total.SpentMicro += delta.SpentMicro
	total.HeldMicro += delta.HeldMicro
	groups[key] = total
}
