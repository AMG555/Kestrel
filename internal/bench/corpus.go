package bench

// The shipped corpus names, stable so a baseline file and a CI step can name
// one.
const (
	// ImportCorpusName scores Kestrel's scanner-import fidelity.
	ImportCorpusName = "import"
	// DedupeCorpusName scores the deterministic near-duplicate analyzer's
	// confident merges and its deliberate non-merges.
	DedupeCorpusName = "dedupe"
)

// Corpora returns the shipped corpora in report order. Each corpus is compiled
// in, so the ground truth is versioned with the code that reads it.
func Corpora() []Corpus {
	return []Corpus{
		importCorpus(),
		dedupeCorpus(),
	}
}

func corpusNames() []string {
	corpora := Corpora()
	out := make([]string, 0, len(corpora))
	for _, c := range corpora {
		out = append(out, c.Name)
	}
	return out
}
