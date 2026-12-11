package bench

import (
	"fmt"
	"strings"

	"kestrel/internal/database"
	"kestrel/internal/importer"
)

// importCorpusVersion is bumped when a case or its ground truth changes.
const importCorpusVersion = "1"

// importCorpus scores Kestrel's scanner-import fidelity: given the raw output of
// Nmap, Nuclei or Burp, does the real importer carry every finding the scanner
// reported (recall) and fabricate none (precision)?
//
// The ground truth is read out of the fixtures by hand, from what the scanner
// itself asserts — a host with an NSE vulnerability script, a Nuclei
// `matched-at` line, a Burp issue element — never by running the importer, so a
// case cannot become vacuously true. A unit is a finding's identity: its title
// and its target.
func importCorpus() Corpus {
	return Corpus{
		Name:    ImportCorpusName,
		Version: importCorpusVersion,
		Description: "Scanner-import fidelity: every finding Nmap/Nuclei/Burp reported " +
			"is imported, and none is invented.",
		Stage: importStage,
		Cases: []Case{
			nmapVulnerableCase(),
			nmapBenignCase(),
			nucleiStreamCase(),
			nucleiArrayCase(),
			burpCase(),
		},
	}
}

// importStage runs the real parser for the case's scanner dialect and reduces
// each produced finding to its identity key.
func importStage(c Case) ([]Unit, error) {
	data := []byte(c.Input)
	var vulns []*database.Vulnerability
	var err error
	switch strings.ToLower(strings.TrimSpace(c.Format)) {
	case "nmap":
		_, vulns, err = importer.ParseNmap(data, "bench")
	case "nuclei":
		_, vulns, err = importer.ParseNuclei(data, "bench")
	case "burp":
		_, vulns, err = importer.ParseBurp(data, "bench")
	default:
		return nil, fmt.Errorf("import corpus: unknown scanner dialect %q", c.Format)
	}
	if err != nil {
		return nil, err
	}
	out := make([]Unit, 0, len(vulns))
	for _, v := range vulns {
		out = append(out, findingKey(v.Title, v.Target))
	}
	return out, nil
}

// findingKey is a finding's identity for scoring: its title and target, folded
// the way every other Kestrel identity fold works — lower-cased with runs of
// whitespace collapsed — so a case does not depend on incidental spacing. The
// fold is deliberately shallow: it must not be asked to make two genuinely
// different findings match.
func findingKey(title, target string) string {
	return keyPart(title) + "|" + keyPart(target)
}

func keyPart(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func nmapVulnerableCase() Case {
	return Case{
		ID:     "IMP-NMAP-01",
		Corpus: ImportCorpusName,
		Format: "nmap",
		Note:   "one open port has an NSE vulnerability script, two others have none",
		Input: `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="web.example.com"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0"/>
        <script id="http-title" output="Example Web App"/>
        <script id="ssl-heartbleed" output="State: VULNERABLE&#10;  CVE-2014-0160"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="open"/>
        <service name="mysql" product="MySQL" version="5.7"/>
      </port>
    </ports>
  </host>
</nmaprun>`,
		Want: []Unit{
			// The single NSE script the scanner marked vulnerable becomes one
			// finding, targeted at the host:port it fired on. The benign
			// http-title script and the two script-less ports yield nothing.
			"ssl-heartbleed on 10.0.0.5:443|10.0.0.5:443",
		},
	}
}

func nmapBenignCase() Case {
	return Case{
		ID:     "IMP-NMAP-02",
		Corpus: ImportCorpusName,
		Format: "nmap",
		Note:   "precision control: a service banner and a closed port must yield no finding",
		Input: `<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4"/>
        <script id="http-title" output="Welcome to the test server"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="closed"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>`,
		Want: nil,
	}
}

func nucleiStreamCase() Case {
	return Case{
		ID:     "IMP-NUCLEI-01",
		Corpus: ImportCorpusName,
		Format: "nuclei",
		Note:   "JSONL stream, three results at three severities",
		Input: `{"template-id":"CVE-2021-44228","info":{"name":"Apache Log4j2 Remote Code Execution","severity":"critical"},"type":"http","host":"https://app.example.com","matched-at":"https://app.example.com/api"}
{"template-id":"tech-detect","info":{"name":"Wappalyzer Technology Detection","severity":"info"},"type":"http","host":"https://app.example.com","matched-at":"https://app.example.com/"}
{"template-id":"exposed-git-config","info":{"name":"Exposed Git Configuration","severity":"medium"},"type":"http","host":"https://app.example.com","matched-at":"https://app.example.com/.git/config"}`,
		Want: []Unit{
			"apache log4j2 remote code execution|https://app.example.com/api",
			"wappalyzer technology detection|https://app.example.com/",
			"exposed git configuration|https://app.example.com/.git/config",
		},
	}
}

func nucleiArrayCase() Case {
	return Case{
		ID:     "IMP-NUCLEI-02",
		Corpus: ImportCorpusName,
		Format: "nuclei",
		Note:   "JSON array; a result with no info.name falls back to its template id",
		Input: `[
  {"template-id":"generic-sqli","info":{"severity":"high"},"type":"http","matched-at":"http://shop.example.com/search?q=1"},
  {"template-id":"missing-csp","info":{"name":"Missing Content-Security-Policy Header","severity":"low"},"type":"http","matched-at":"http://shop.example.com/"}
]`,
		Want: []Unit{
			"generic-sqli|http://shop.example.com/search?q=1",
			"missing content-security-policy header|http://shop.example.com/",
		},
	}
}

func burpCase() Case {
	return Case{
		ID:     "IMP-BURP-01",
		Corpus: ImportCorpusName,
		Format: "burp",
		Note:   "two Burp issues with HTML-wrapped background text",
		Input: `<?xml version="1.0"?>
<issues>
  <issue>
    <name>SQL injection</name>
    <host ip="203.0.113.10">https://app.example.com</host>
    <path>/rest/products/search</path>
    <location>/rest/products/search?q=1</location>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <issueBackground><![CDATA[<p>The application appears to be vulnerable to SQL injection.</p>]]></issueBackground>
    <issueDetail><![CDATA[The q parameter returned a database error.]]></issueDetail>
    <remediationBackground><![CDATA[<p>Use parameterized queries.</p>]]></remediationBackground>
  </issue>
  <issue>
    <name>Cookie without HttpOnly flag set</name>
    <host ip="203.0.113.10">https://app.example.com</host>
    <path>/</path>
    <location>/</location>
    <severity>Information</severity>
    <confidence>Certain</confidence>
  </issue>
</issues>`,
		Want: []Unit{
			"sql injection|https://app.example.com/rest/products/search?q=1",
			"cookie without httponly flag set|https://app.example.com/",
		},
	}
}
