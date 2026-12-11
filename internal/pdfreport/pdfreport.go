// Package pdfreport renders a deterministic, dependency-free PDF deliverable
// from a set of assessment findings.
//
// It implements only what a printable report needs — a title block, summary
// lines, and a sequence of titled finding blocks with wrapped body text — and
// nothing more. Layout is a pure function of its input, so the same Options
// always produce byte-identical output: there is no clock, no map iteration and
// no random identifier in the stream. Page content is written uncompressed, so a
// consumer (or a test) can read the text directly, and every string is escaped
// into a PDF literal and encoded to WinAnsi, so a lone parenthesis in a finding
// title cannot break the document.
package pdfreport

import (
	"bytes"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Page geometry, in PostScript points (72 per inch). A4 portrait.
const (
	pageWidth    = 595.0
	pageHeight   = 842.0
	marginX      = 54.0
	marginTop    = 54.0
	marginBottom = 54.0
)

const contentWidth = pageWidth - 2*marginX

// Font resource names, matching the two Type1 fonts in the page resources.
const (
	fontRegular = "F1"
	fontBold    = "F2"
)

// Options describes the report to render. Every field is optional; an empty
// report still produces a valid single-page PDF.
type Options struct {
	// Title is the report heading (for example, "Security Assessment Report").
	Title string
	// Project names the engagement and is printed under the title.
	Project string
	// GeneratedAt, when non-zero, is printed under the title and recorded as the
	// PDF creation date. It is the only source of time in the output.
	GeneratedAt time.Time
	// Summary is a list of summary lines (severity counts and the like).
	Summary []string
	// Findings are rendered in order as titled blocks.
	Findings []Finding
}

// Finding is one finding block. Title is required; the rest is optional and
// omitted from the layout when blank. Lines are wrapped body text, already
// composed by the caller (for example, description and remediation).
type Finding struct {
	Title    string
	Severity string
	Status   string
	Target   string
	Lines    []string
}

// Render lays out the report and returns a complete PDF 1.4 document.
func Render(opts Options) []byte {
	r := &renderer{}
	r.newPage()

	if title := strings.TrimSpace(opts.Title); title != "" {
		for _, ln := range wrapText(title, maxChars(20, true)) {
			r.line(fontBold, 20, 26, ln)
		}
	}
	if project := strings.TrimSpace(opts.Project); project != "" {
		for _, ln := range wrapText("Project: "+project, maxChars(12, false)) {
			r.line(fontRegular, 12, 16, ln)
		}
	}
	if !opts.GeneratedAt.IsZero() {
		r.line(fontRegular, 9, 12, "Generated: "+opts.GeneratedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	r.rule()

	if len(opts.Summary) > 0 {
		r.line(fontBold, 12, 18, "Summary")
		for _, s := range opts.Summary {
			for _, ln := range wrapText(s, maxChars(10, false)) {
				r.line(fontRegular, 10, 14, ln)
			}
		}
		r.gap(8)
	}

	r.line(fontBold, 13, 20, "Findings")
	if len(opts.Findings) == 0 {
		r.line(fontRegular, 10, 14, "No findings recorded.")
	}
	for i := range opts.Findings {
		f := &opts.Findings[i]

		// Keep a heading with at least a few lines of its block rather than
		// stranding it at the bottom of a page.
		r.ensure(48)

		heading := strings.TrimSpace(f.Title)
		if sev := strings.ToUpper(strings.TrimSpace(f.Severity)); sev != "" {
			heading = sev + " - " + heading
		}
		for _, ln := range wrapText(heading, maxChars(12, true)) {
			r.line(fontBold, 12, 17, ln)
		}
		if meta := metaLine(f); meta != "" {
			for _, ln := range wrapText(meta, maxChars(9, false)) {
				r.line(fontRegular, 9, 12, ln)
			}
		}
		for _, body := range f.Lines {
			for _, ln := range wrapText(body, maxChars(10, false)) {
				r.line(fontRegular, 10, 14, ln)
			}
		}
		r.gap(10)
	}

	return r.build(opts)
}

// metaLine joins the optional one-line fields of a finding.
func metaLine(f *Finding) string {
	var parts []string
	if s := strings.TrimSpace(f.Status); s != "" {
		parts = append(parts, "Status: "+s)
	}
	if t := strings.TrimSpace(f.Target); t != "" {
		parts = append(parts, "Target: "+t)
	}
	return strings.Join(parts, "    ")
}

// renderer accumulates page content while laying out the report.
type renderer struct {
	pages []*contentPage
	cur   *contentPage
}

// contentPage is one page's content stream plus the current baseline.
type contentPage struct {
	buf bytes.Buffer
	y   float64
}

func (r *renderer) newPage() {
	r.cur = &contentPage{y: pageHeight - marginTop}
	r.pages = append(r.pages, r.cur)
}

// ensure starts a new page when the next block would not fit above the bottom
// margin.
func (r *renderer) ensure(space float64) {
	if r.cur == nil || r.cur.y-space < marginBottom {
		r.newPage()
	}
}

// line writes one text line at the current baseline and advances past it.
func (r *renderer) line(font string, size, leading float64, text string) {
	r.ensure(leading)
	fmt.Fprintf(&r.cur.buf, "BT /%s %.1f Tf 1 0 0 1 %.1f %.1f Tm ", font, size, marginX, r.cur.y)
	r.cur.buf.WriteByte('(')
	r.cur.buf.Write(encodePDFString(text))
	r.cur.buf.WriteString(") Tj ET\n")
	r.cur.y -= leading
}

// gap advances the baseline by h points without forcing a page break.
func (r *renderer) gap(h float64) {
	r.cur.y -= h
}

// rule draws a horizontal rule across the content width.
func (r *renderer) rule() {
	r.ensure(10)
	fmt.Fprintf(&r.cur.buf, "%.1f %.1f m %.1f %.1f l S\n", marginX, r.cur.y, pageWidth-marginX, r.cur.y)
	r.cur.y -= 10
}

// build assembles the object graph, cross-reference table and trailer.
func (r *renderer) build(opts Options) []byte {
	n := len(r.pages)
	total := 5 + 2*n

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n")
	// A binary comment marks the file as binary for transfer tools.
	out.WriteString("%\xE2\xE3\xCF\xD3\n")

	offsets := make([]int, total+1)
	writeObj := func(num int, body []byte) {
		offsets[num] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n", num)
		out.Write(body)
		out.WriteString("\nendobj\n")
	}

	kids := make([]string, n)
	for i := range kids {
		kids[i] = fmt.Sprintf("%d 0 R", 6+2*i)
	}
	writeObj(1, []byte("<< /Type /Catalog /Pages 2 0 R >>"))
	writeObj(2, []byte(fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] >>", n, strings.Join(kids, " "))))
	writeObj(3, []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"))
	writeObj(4, []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"))
	writeObj(5, infoDict(opts))

	for i, p := range r.pages {
		pageObj := 6 + 2*i
		contentObj := pageObj + 1
		writeObj(pageObj, []byte(fmt.Sprintf(
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
			pageWidth, pageHeight, contentObj)))
		data := p.buf.Bytes()
		var cb bytes.Buffer
		fmt.Fprintf(&cb, "<< /Length %d >>\nstream\n", len(data))
		cb.Write(data)
		cb.WriteString("\nendstream")
		writeObj(contentObj, cb.Bytes())
	}

	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n", total+1)
	out.WriteString("0000000000 65535 f \n")
	for i := 1; i <= total; i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", total+1, xrefOffset)
	return out.Bytes()
}

// infoDict builds the document information dictionary. The creation date is
// omitted entirely when no time was supplied, so a clock-free render stays
// byte-stable.
func infoDict(opts Options) []byte {
	var b bytes.Buffer
	b.WriteString("<< /Producer (Kestrel)")
	b.WriteString(" /Title (")
	b.Write(encodePDFString(opts.Title))
	b.WriteString(")")
	if !opts.GeneratedAt.IsZero() {
		b.WriteString(" /CreationDate (D:")
		b.WriteString(opts.GeneratedAt.UTC().Format("20060102150405"))
		b.WriteString("Z)")
	}
	b.WriteString(" >>")
	return b.Bytes()
}

// winAnsiExtras maps the handful of common Windows-1252 punctuation runes to
// their single-byte codes, so a curly quote survives instead of degrading to a
// question mark.
var winAnsiExtras = map[rune]byte{
	'\u2018': 0x91, '\u2019': 0x92, '\u201c': 0x93, '\u201d': 0x94,
	'\u2022': 0x95, '\u2013': 0x96, '\u2014': 0x97, '\u2026': 0x85,
}

// encodePDFString escapes a string into a PDF literal and encodes it to WinAnsi.
// The backslash, and both parentheses, are escaped; a line break becomes a
// space; Latin-1 and the common Windows-1252 punctuation map to their single
// byte; anything else is replaced with a question mark so the stream is always
// well-formed.
func encodePDFString(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r == '\\' || r == '(' || r == ')':
			out = append(out, '\\', byte(r))
		case r == '\r' || r == '\n':
			out = append(out, ' ')
		case r >= 32 && r <= 126:
			out = append(out, byte(r))
		case r >= 160 && r <= 255:
			out = append(out, byte(r))
		default:
			if b, ok := winAnsiExtras[r]; ok {
				out = append(out, b)
			} else {
				out = append(out, '?')
			}
		}
	}
	return out
}

// maxChars estimates how many characters fit in one line for a font size,
// assuming Helvetica's average glyph advance of roughly half an em.
func maxChars(size float64, bold bool) int {
	avg := 0.52 * size
	if bold {
		avg = 0.56 * size
	}
	n := int(contentWidth / avg)
	if n < 1 {
		n = 1
	}
	return n
}

// wrapText word-wraps s to at most maxChars runes per line, preserving explicit
// newlines and hard-splitting tokens that are longer than a full line. An empty
// paragraph yields an empty line.
func wrapText(s string, limit int) []string {
	if limit < 1 {
		limit = 1
	}
	var out []string
	for _, para := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		para = strings.TrimRight(para, " \t")
		if strings.TrimSpace(para) == "" {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, word := range strings.Fields(para) {
			for utf8.RuneCountInString(word) > limit {
				if cur != "" {
					out = append(out, cur)
					cur = ""
				}
				runes := []rune(word)
				out = append(out, string(runes[:limit]))
				word = string(runes[limit:])
			}
			switch {
			case cur == "":
				cur = word
			case utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(word) <= limit:
				cur += " " + word
			default:
				out = append(out, cur)
				cur = word
			}
		}
		if cur != "" {
			out = append(out, cur)
		}
	}
	return out
}
