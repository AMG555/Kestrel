// Package pricing turns the token usage Kestrel already records into a
// monetary cost estimate.
//
// Rates are operator-supplied and matched by model id, so an estimate is only
// produced for models the operator has priced. A model with no matching rate is
// reported as unpriced rather than guessed at: silently inventing a price would
// make a spend report untrustworthy, which is the opposite of what it is for.
package pricing

import (
	"sort"
	"strings"

	"kestrel/internal/config"
)

// DefaultCurrency is used when the config does not name one.
const DefaultCurrency = "USD"

// tokensPerMillion is the denominator for per-million-token rates.
const tokensPerMillion = 1_000_000.0

// Rate maps a case-insensitive substring of a model id to per-million-token
// rates. The first matching rate wins.
type Rate struct {
	Pattern            string
	InputPerMTok       float64
	OutputPerMTok      float64
	CachedInputPerMTok float64
}

// Table prices model usage. The zero value prices nothing.
type Table struct {
	Enabled  bool
	Currency string
	Rates    []Rate
}

// Row is one model's aggregated token usage.
type Row struct {
	Model            string
	PromptTokens     int64
	CompletionTokens int64
	CachedTokens     int64
}

// ModelCost is the priced result for one model.
type ModelCost struct {
	Model  string  `json:"model"`
	Cost   float64 `json:"cost"`
	Priced bool    `json:"priced"`
}

// Estimate is the cost rollup over a set of usage rows.
type Estimate struct {
	Currency       string      `json:"currency"`
	Total          float64     `json:"total"`
	Priced         bool        `json:"priced"` // at least one row matched a rate
	PricedModels   int         `json:"priced_models"`
	UnpricedModels []string    `json:"unpriced_models,omitempty"`
	ByModel        []ModelCost `json:"by_model"`
}

// FromConfig builds a table from configuration. An empty (or entirely invalid)
// rate list produces a valid table that prices nothing.
func FromConfig(c config.PricingConfig) Table {
	currency := strings.ToUpper(strings.TrimSpace(c.Currency))
	if currency == "" {
		currency = DefaultCurrency
	}
	t := Table{Enabled: c.EnabledEffective(), Currency: currency}
	if !t.Enabled {
		return t
	}
	for _, r := range c.Rates {
		pattern := strings.ToLower(strings.TrimSpace(r.ModelPattern))
		if pattern == "" {
			continue
		}
		if r.InputPerMTok < 0 || r.OutputPerMTok < 0 || r.CachedInputPerMTok < 0 {
			continue
		}
		t.Rates = append(t.Rates, Rate{
			Pattern:            pattern,
			InputPerMTok:       r.InputPerMTok,
			OutputPerMTok:      r.OutputPerMTok,
			CachedInputPerMTok: r.CachedInputPerMTok,
		})
	}
	return t
}

// rateFor returns the first matching rate for a model id.
func (t Table) rateFor(model string) (Rate, bool) {
	if !t.Enabled {
		return Rate{}, false
	}
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return Rate{}, false
	}
	for _, r := range t.Rates {
		if r.Pattern != "" && strings.Contains(m, r.Pattern) {
			return r, true
		}
	}
	return Rate{}, false
}

// Cost computes the cost of one model's usage, and whether the model was priced.
//
// Prompt tokens are normally inclusive of cache hits, so cached tokens are
// billed at the cached rate and the remainder at the input rate; if a cached
// rate is not configured, cached tokens fall back to the input rate rather than
// being billed at zero.
func (t Table) Cost(model string, promptTokens, completionTokens, cachedTokens int64) (float64, bool) {
	r, ok := t.rateFor(model)
	if !ok {
		return 0, false
	}
	prompt := nonNegative(promptTokens)
	completion := nonNegative(completionTokens)
	cached := nonNegative(cachedTokens)
	if cached > prompt {
		cached = prompt
	}
	billableInput := prompt - cached

	cachedRate := r.CachedInputPerMTok
	if cachedRate == 0 {
		cachedRate = r.InputPerMTok
	}

	cost := float64(billableInput)/tokensPerMillion*r.InputPerMTok +
		float64(cached)/tokensPerMillion*cachedRate +
		float64(completion)/tokensPerMillion*r.OutputPerMTok
	if cost < 0 {
		return 0, false
	}
	return cost, true
}

func nonNegative(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

// Estimate rolls up cost across usage rows. Rows for the same model are summed;
// unpriced models are listed so the caller can say "some spend is unaccounted
// for" instead of presenting a total that quietly ignores them.
func (t Table) Estimate(rows []Row) Estimate {
	out := Estimate{
		Currency: t.Currency,
		ByModel:  []ModelCost{},
	}
	if out.Currency == "" {
		out.Currency = DefaultCurrency
	}

	type agg struct {
		prompt, completion, cached int64
	}
	order := []string{}
	byModel := map[string]*agg{}
	for _, row := range rows {
		model := strings.TrimSpace(row.Model)
		if model == "" {
			model = "unknown"
		}
		a, seen := byModel[model]
		if !seen {
			a = &agg{}
			byModel[model] = a
			order = append(order, model)
		}
		a.prompt += nonNegative(row.PromptTokens)
		a.completion += nonNegative(row.CompletionTokens)
		a.cached += nonNegative(row.CachedTokens)
	}

	unpriced := []string{}
	for _, model := range order {
		a := byModel[model]
		cost, priced := t.Cost(model, a.prompt, a.completion, a.cached)
		out.ByModel = append(out.ByModel, ModelCost{Model: model, Cost: cost, Priced: priced})
		if priced {
			out.Total += cost
			out.PricedModels++
			out.Priced = true
		} else if a.prompt > 0 || a.completion > 0 || a.cached > 0 {
			unpriced = append(unpriced, model)
		}
	}
	sort.SliceStable(out.ByModel, func(i, j int) bool {
		return out.ByModel[i].Cost > out.ByModel[j].Cost
	})
	sort.Strings(unpriced)
	out.UnpricedModels = unpriced
	return out
}
