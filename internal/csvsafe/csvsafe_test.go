package csvsafe

import "testing"

func TestCell(t *testing.T) {
	cases := map[string]string{
		"=":                    "'=",
		"=1+1":                 "'=1+1",
		"+SUM(A1)":             "'+SUM(A1)",
		"-2+3":                 "'-2+3",
		"@SUM(A1)":             "'@SUM(A1)",
		"\tcmd":                "'\tcmd",
		"\rDDE":                "'\rDDE",
		"normal value":         "normal value",
		"":                     "",
		"-":                    "'-",
		"http://target/x?a=1":  "http://target/x?a=1",
		"  leading space safe": "  leading space safe",
	}
	for in, want := range cases {
		if got := Cell(in); got != want {
			t.Errorf("Cell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRow(t *testing.T) {
	got := Row([]string{"id", "=cmd|'/C calc'!A0", "ok"})
	want := []string{"id", "'=cmd|'/C calc'!A0", "ok"}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("field %d = %q, want %q", i, got[i], want[i])
		}
	}
}
