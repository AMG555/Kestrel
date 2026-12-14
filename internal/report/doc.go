// Package report generates client deliverables from project facts, vulnerabilities,
// assets, and attack-chain data: Markdown assessment reports, OASIS SARIF 2.1.0,
// share/HTML permalinks, Nuclei templates, and standalone PoC scripts.
//
// Every deliverable is rendered from one canonical Document (document.go), so a
// derived fact — a severity bucket, a verdict, a reliability cap — is computed
// once and cannot differ between formats. The document itself serializes as
// versioned, byte-stable JSON.
package report
