// Package csvsafe neutralizes spreadsheet formula injection in CSV exports.
//
// Spreadsheet applications (Excel, LibreOffice, Google Sheets) treat a cell
// whose text begins with "=", "+", "-", "@", a tab or a carriage return as a
// formula or a macro invocation. A pentest report or audit export contains
// attacker-influenced strings (finding titles, evidence, URLs, HTTP responses),
// so exporting them verbatim lets a target plant a formula that executes when
// an analyst opens the file. Prefixing such cells with a single quote makes the
// spreadsheet treat the value as literal text while remaining readable.
package csvsafe

// riskyPrefixes are the leading bytes that spreadsheet applications interpret
// as the start of a formula, a macro, or a cross-sheet reference.
var riskyPrefixes = []byte{'=', '+', '-', '@', '\t', '\r'}

// guard is the single quote used to defang a risky cell. Spreadsheets strip a
// leading apostrophe and display the remainder as text.
const guard = "'"

// Cell returns a spreadsheet-safe form of a single CSV field. A value that
// begins with a risky prefix is prefixed with a single quote; everything else
// (including empty strings) is returned unchanged.
func Cell(v string) string {
	if v == "" {
		return v
	}
	for _, p := range riskyPrefixes {
		if v[0] == p {
			return guard + v
		}
	}
	return v
}

// Row applies Cell to every field of a record and returns a new slice.
func Row(fields []string) []string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = Cell(f)
	}
	return out
}
