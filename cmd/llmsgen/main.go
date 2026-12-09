// Command llmsgen writes the machine-readable documentation surface
// (llms.txt and llms-full.txt) from the repository docs.
//
// Usage:
//
//	go run ./cmd/llmsgen -root .          # write the files
//	go run ./cmd/llmsgen -root . -check   # verify they are up to date (CI)
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"kestrel/internal/llmstxt"
)

func main() {
	root := flag.String("root", ".", "repository root containing README.md and docs/")
	check := flag.Bool("check", false, "verify the committed files are up to date instead of writing them")
	flag.Parse()

	short, full, err := llmstxt.Generate(*root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "llmsgen: %v\n", err)
		os.Exit(1)
	}

	targets := []struct {
		name string
		data []byte
	}{
		{llmstxt.ShortName, short},
		{llmstxt.FullName, full},
	}

	if *check {
		stale := false
		for _, t := range targets {
			got, readErr := os.ReadFile(filepath.Join(*root, t.name))
			if readErr != nil {
				fmt.Fprintf(os.Stderr, "llmsgen: %s missing (%v)\n", t.name, readErr)
				stale = true
				continue
			}
			if string(got) != string(t.data) {
				fmt.Fprintf(os.Stderr, "llmsgen: %s is stale\n", t.name)
				stale = true
			}
		}
		if stale {
			fmt.Fprintln(os.Stderr, "llmsgen: run `go run ./cmd/llmsgen -root .` to regenerate")
			os.Exit(1)
		}
		fmt.Println("llms.txt and llms-full.txt are up to date")
		return
	}

	for _, t := range targets {
		if err := os.WriteFile(filepath.Join(*root, t.name), t.data, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "llmsgen: write %s: %v\n", t.name, err)
			os.Exit(1)
		}
	}
	fmt.Printf("wrote %s (%d bytes) and %s (%d bytes)\n", llmstxt.ShortName, len(short), llmstxt.FullName, len(full))
}
