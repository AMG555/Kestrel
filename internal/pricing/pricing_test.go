package pricing

import (
	"math"
	"testing"

	"kestrel/internal/config"
)

func floatEq(a, b float64) bool {
	return math.Abs(a-b) < 1e-9
}

func testTable() Table {
	return Table{
		Enabled:  true,
		Currency: "USD",
		Rates: []Rate{
			{Pattern: "gpt-4o-mini", InputPerMTok: 0.15, OutputPerMTok: 0.60, CachedInputPerMTok: 0.075},
			{Pattern: "gpt-4o", InputPerMTok: 2.50, OutputPerMTok: 10.0, CachedInputPerMTok: 1.25},
			{Pattern: "claude-opus", InputPerMTok: 15.0, OutputPerMTok: 75.0},
		},
	}
}

// TestCostMath covers the basic per-million-token multiplication.
func TestCostMath(t *testing.T) {
	cost, priced := testTable().Cost("gpt-4o", 1_000_000, 500_000, 0)
	if !priced {
		t.Fatal("gpt-4o should be priced")
	}
	// 1M input @ $2.50 + 0.5M output @ $10.00 = 2.50 + 5.00
	if !floatEq(cost, 7.5) {
		t.Fatalf("cost = %v, want 7.5", cost)
	}
}

// TestCostCachedSplit: cached prompt tokens are billed at the cached rate and
// the remainder at the input rate, never double-billed.
func TestCostCachedSplit(t *testing.T) {
	cost, _ := testTable().Cost("gpt-4o", 1_000_000, 0, 400_000)
	// 0.6M input @ $2.50 = 1.50; 0.4M cached @ $1.25 = 0.50
	if !floatEq(cost, 2.0) {
		t.Fatalf("cost = %v, want 2.0", cost)
	}
}

// TestCostCachedFallback: with no cached rate configured, cached tokens fall back
// to the input rate rather than being billed at zero.
func TestCostCachedFallback(t *testing.T) {
	cost, _ := testTable().Cost("claude-opus", 1_000_000, 0, 500_000)
	if !floatEq(cost, 15.0) {
		t.Fatalf("cost = %v, want 15.0", cost)
	}
}

// TestCostClampsCachedOverPrompt: a provider reporting more cached tokens than
// prompt tokens must not produce a negative billable amount; the whole prompt is
// simply billed at the cached rate.
func TestCostClampsCachedOverPrompt(t *testing.T) {
	cost, _ := testTable().Cost("gpt-4o", 1_000_000, 0, 2_000_000)
	// Clamped to 1M cached @ $1.25 = 1.25, nothing at the input rate.
	if !floatEq(cost, 1.25) {
		t.Fatalf("cost = %v, want 1.25", cost)
	}
}

// TestCostFirstMatchWins: a cheap variant must match its own (earlier) rate, not
// the family rate.
func TestCostFirstMatchWins(t *testing.T) {
	cost, _ := testTable().Cost("gpt-4o-mini", 1_000_000, 0, 0)
	if !floatEq(cost, 0.15) {
		t.Fatalf("cost = %v, want 0.15", cost)
	}
}

// TestCostUnpriced: a model with no matching rate is not guessed.
func TestCostUnpriced(t *testing.T) {
	cost, priced := testTable().Cost("mystery-model", 1_000_000, 1_000_000, 0)
	if priced || cost != 0 {
		t.Fatalf("unpriced model should yield (0,false), got (%v,%v)", cost, priced)
	}
}

// TestCostNegativeTokensClamped guards against a malformed usage row producing a
// negative cost.
func TestCostNegativeTokensClamped(t *testing.T) {
	cost, priced := testTable().Cost("gpt-4o", -1000, -1000, -1000)
	if !priced || cost != 0 {
		t.Fatalf("negative tokens should clamp to zero cost, got (%v,%v)", cost, priced)
	}
}

// TestEstimateRollupAggregatesAndSorts: rows for one model sum, and the report
// lists priced vs unpriced models honestly.
func TestEstimateRollupAggregatesAndSorts(t *testing.T) {
	rows := []Row{
		{Model: "gpt-4o-mini", PromptTokens: 1_000_000, CompletionTokens: 0},
		{Model: "gpt-4o", PromptTokens: 1_000_000, CompletionTokens: 0},
		{Model: "gpt-4o-mini", PromptTokens: 1_000_000, CompletionTokens: 0},
		{Model: "mystery", PromptTokens: 5_000_000},
	}
	est := testTable().Estimate(rows)
	if est.Currency != "USD" {
		t.Fatalf("currency = %q", est.Currency)
	}
	// mini 2M @ $0.15 = 0.30; gpt-4o 1M @ $2.50 = 2.50
	if !floatEq(est.Total, 2.80) {
		t.Fatalf("total = %v, want 2.80", est.Total)
	}
	if !est.Priced || est.PricedModels != 2 {
		t.Fatalf("priced=%v pricedModels=%d", est.Priced, est.PricedModels)
	}
	if len(est.UnpricedModels) != 1 || est.UnpricedModels[0] != "mystery" {
		t.Fatalf("unpriced = %v", est.UnpricedModels)
	}
	// Sorted by cost descending: gpt-4o first, then mini.
	if len(est.ByModel) != 3 || est.ByModel[0].Model != "gpt-4o" {
		t.Fatalf("byModel order = %#v", est.ByModel)
	}
	if !floatEq(est.ByModel[len(est.ByModel)-1].Cost, 0) {
		t.Fatalf("unpriced row should sort last with cost 0: %#v", est.ByModel)
	}
}

// TestEstimateEmptyAndDisabled: an empty table or disabled switch never invents
// a cost.
func TestEstimateEmptyAndDisabled(t *testing.T) {
	rows := []Row{{Model: "gpt-4o", PromptTokens: 10}}
	for _, tbl := range []Table{{}, {Enabled: false, Currency: "USD", Rates: testTable().Rates}} {
		est := tbl.Estimate(rows)
		if est.Priced || est.Total != 0 {
			t.Fatalf("table %#v should price nothing, got %#v", tbl, est)
		}
		if est.Currency == "" {
			t.Fatal("estimate should always carry a currency")
		}
	}
}

// TestFromConfig covers defaults and dropping invalid entries.
func TestFromConfig(t *testing.T) {
	tbl := FromConfig(config.PricingConfig{})
	if !tbl.Enabled || tbl.Currency != DefaultCurrency || len(tbl.Rates) != 0 {
		t.Fatalf("empty config = %#v", tbl)
	}

	off := false
	tbl = FromConfig(config.PricingConfig{Enabled: &off, Currency: "eur", Rates: []config.ModelRate{{ModelPattern: "x", InputPerMTok: 1}}})
	if tbl.Enabled || len(tbl.Rates) != 0 {
		t.Fatalf("disabled config should not build rates: %#v", tbl)
	}

	tbl = FromConfig(config.PricingConfig{
		Currency: "eur",
		Rates: []config.ModelRate{
			{ModelPattern: "  MY-MODEL ", InputPerMTok: 1, OutputPerMTok: 2},
			{ModelPattern: "", InputPerMTok: 9},
			{ModelPattern: "negative", InputPerMTok: -1},
		},
	})
	if tbl.Currency != "EUR" {
		t.Fatalf("currency = %q, want EUR", tbl.Currency)
	}
	if len(tbl.Rates) != 1 {
		t.Fatalf("rates = %#v, want only the valid entry", tbl.Rates)
	}
	if tbl.Rates[0].Pattern != "my-model" {
		t.Fatalf("pattern = %q, want lowercased trimmed", tbl.Rates[0].Pattern)
	}
}
