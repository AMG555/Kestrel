package app

import (
	"errors"
	"net/http"
	"testing"
)

func TestToolExecutionErrorStatus(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, http.StatusOK},
		{"authorization", errors.New("tool authorization denied: no access to conversation abc"), http.StatusForbidden},
		{"other", errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		if got := toolExecutionErrorStatus(tc.err); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}
