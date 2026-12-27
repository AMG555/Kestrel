package config

import "testing"

func TestVerificationConfigEffectiveTimeoutIsBounded(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{in: 0, want: 8},
		{in: -5, want: 8},
		{in: 1, want: 1},
		{in: 30, want: 30},
		{in: 31, want: 30},
		{in: 9999, want: 30},
	}
	for _, tc := range cases {
		if got := (VerificationConfig{TimeoutSeconds: tc.in}).EffectiveTimeoutSeconds(); got != tc.want {
			t.Errorf("EffectiveTimeoutSeconds(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestVerificationConfigDefaultsOff(t *testing.T) {
	cfg := Config{}
	if cfg.Verification.AutoVerifyOnRecord || cfg.Verification.AllowPrivate {
		t.Fatal("verification must default off")
	}
}
