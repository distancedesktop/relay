package e2etestvectors

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestGeneratedVectorValidates(t *testing.T) {
	vector, err := Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := Validate(vector); err != nil {
		t.Fatalf("Validate generated vector: %v", err)
	}
}

func TestGeneratorIsDeterministic(t *testing.T) {
	first, err := Build()
	if err != nil {
		t.Fatalf("first Build: %v", err)
	}
	second, err := Build()
	if err != nil {
		t.Fatalf("second Build: %v", err)
	}
	firstBytes, err := Marshal(first)
	if err != nil {
		t.Fatalf("marshal first: %v", err)
	}
	secondBytes, err := Marshal(second)
	if err != nil {
		t.Fatalf("marshal second: %v", err)
	}
	if !bytes.Equal(firstBytes, secondBytes) {
		t.Fatal("generator output is not deterministic")
	}
}

func TestCommittedVectorFileMatchesGeneratorAndValidates(t *testing.T) {
	committed, err := os.ReadFile("../../testvectors/e2e/vectors.json")
	if err != nil {
		t.Fatalf("read committed vectors: %v", err)
	}
	var vector Vector
	if err := json.Unmarshal(committed, &vector); err != nil {
		t.Fatalf("unmarshal committed vectors: %v", err)
	}
	if err := Validate(&vector); err != nil {
		t.Fatalf("Validate committed vector file: %v", err)
	}

	regenerated, err := Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	regeneratedBytes, err := Marshal(regenerated)
	if err != nil {
		t.Fatalf("marshal regenerated vectors: %v", err)
	}
	if !bytes.Equal(committed, regeneratedBytes) {
		t.Fatal("committed vector file differs from deterministic generator output")
	}
}
