package traffic

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HARVersion is the HAR specification version this exporter emits.
const HARVersion = "1.2"

// harLog and friends are the minimal HAR 1.2 shape. Only the fields a traffic
// viewer reads are populated; sizes are -1 where the true value is unknown,
// which is how HAR signals "not available".
type harLog struct {
	Log harRoot `json:"log"`
}

type harRoot struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            int64       `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           harCache    `json:"cache"`
	Timings         harTimings  `json:"timings"`
}

type harRequest struct {
	Method      string       `json:"method"`
	URL         string       `json:"url"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []struct{}   `json:"cookies"`
	Headers     []harNameVal `json:"headers"`
	QueryString []harNameVal `json:"queryString"`
	HeadersSize int64        `json:"headersSize"`
	BodySize    int64        `json:"bodySize"`
	PostData    *harPost     `json:"postData,omitempty"`
}

type harResponse struct {
	Status      int          `json:"status"`
	StatusText  string       `json:"statusText"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []struct{}   `json:"cookies"`
	Headers     []harNameVal `json:"headers"`
	Content     harContent   `json:"content"`
	RedirectURL string       `json:"redirectURL"`
	HeadersSize int64        `json:"headersSize"`
	BodySize    int64        `json:"bodySize"`
}

type harNameVal struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPost struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type harContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
}

type harCache struct{}

type harTimings struct {
	Send    int64 `json:"send"`
	Wait    int64 `json:"wait"`
	Receive int64 `json:"receive"`
}

// ToHAR renders the exchanges as a HAR 1.2 document. Every field HAR requires is
// present, so the output loads in the common traffic viewers without repair.
func ToHAR(exchanges []*Exchange, creator string) ([]byte, error) {
	if strings.TrimSpace(creator) == "" {
		creator = "kestrel"
	}
	root := harLog{Log: harRoot{
		Version: HARVersion,
		Creator: harCreator{Name: creator, Version: HARVersion},
		Entries: make([]harEntry, 0, len(exchanges)),
	}}
	for _, e := range exchanges {
		if e == nil {
			continue
		}
		root.Log.Entries = append(root.Log.Entries, harEntryFromExchange(e))
	}
	return json.MarshalIndent(root, "", "  ")
}

func harEntryFromExchange(e *Exchange) harEntry {
	reqHeaders := harHeaders(e.RequestHeaders)
	respHeaders := harHeaders(e.ResponseHeaders)

	reqBodySize := e.RequestBodySize
	req := harRequest{
		Method:      e.Method,
		URL:         e.URL,
		HTTPVersion: "HTTP/1.1",
		Cookies:     []struct{}{},
		Headers:     reqHeaders,
		QueryString: harQuery(e.URL),
		HeadersSize: -1,
		BodySize:    reqBodySize,
	}
	if e.RequestBody != "" {
		req.PostData = &harPost{MimeType: headerValue(e.RequestHeaders, "Content-Type"), Text: e.RequestBody}
	}

	started := e.CreatedAt
	if started.IsZero() {
		started = time.Unix(0, 0)
	}
	return harEntry{
		StartedDateTime: started.UTC().Format(time.RFC3339Nano),
		Time:            e.DurationMS,
		Request:         req,
		Response: harResponse{
			Status:      e.Status,
			StatusText:  http.StatusText(e.Status),
			HTTPVersion: "HTTP/1.1",
			Cookies:     []struct{}{},
			Headers:     respHeaders,
			Content: harContent{
				Size:     e.ResponseBodySize,
				MimeType: headerValue(e.ResponseHeaders, "Content-Type"),
				Text:     e.ResponseBody,
			},
			HeadersSize: -1,
			BodySize:    e.ResponseBodySize,
		},
		Cache:   harCache{},
		Timings: harTimings{Send: 0, Wait: e.DurationMS, Receive: 0},
	}
}

func harHeaders(h http.Header) []harNameVal {
	if len(h) == 0 {
		return []harNameVal{}
	}
	out := make([]harNameVal, 0, len(h))
	for name, values := range h {
		for _, v := range values {
			out = append(out, harNameVal{Name: name, Value: v})
		}
	}
	return out
}

func harQuery(raw string) []harNameVal {
	u, err := url.Parse(raw)
	if err != nil {
		return []harNameVal{}
	}
	parts := u.Query()
	out := make([]harNameVal, 0, len(parts))
	for name, values := range parts {
		for _, v := range values {
			out = append(out, harNameVal{Name: name, Value: v})
		}
	}
	return out
}

func headerValue(h http.Header, name string) string {
	if h == nil {
		return ""
	}
	return h.Get(name)
}
