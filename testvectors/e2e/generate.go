package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/distancedesktop/relay/internal/e2etestvectors"
)

func main() {
	outPath := flag.String("out", "testvectors/e2e/vectors.json", "output path")
	flag.Parse()

	vector, err := e2etestvectors.Build()
	if err != nil {
		fatal(err)
	}
	if err := e2etestvectors.Validate(vector); err != nil {
		fatal(fmt.Errorf("generated vector failed internal validation: %w", err))
	}
	encoded, err := e2etestvectors.Marshal(vector)
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*outPath, encoded, 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf("wrote %s (%d bytes)\n", *outPath, len(encoded))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
