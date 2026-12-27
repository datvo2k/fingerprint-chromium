package persona

import (
	"slices"
	"strings"
	"testing"

	"github.com/datvo2k/fingerprint-chromium/personas"
)

func TestBuiltinsAreValid(t *testing.T) {
	entries, err := personas.FS.ReadDir(".")
	if err != nil || len(entries) == 0 {
		t.Fatalf("no built-in personas: %v", err)
	}
	for _, e := range entries {
		id := strings.TrimSuffix(e.Name(), ".json")
		p, err := Load(id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if p.ID != id {
			t.Fatalf("%s declares id %q", e.Name(), p.ID)
		}
	}
}

func TestArgs(t *testing.T) {
	p, err := Load("linux-desktop-01")
	if err != nil {
		t.Fatal(err)
	}
	args := p.Args(1234)
	for _, want := range []string{
		"--fingerprint=1234", "--fingerprint-platform=linux", "--fingerprint-hardware-concurrency=8",
		"--fingerprint-memory=16", "--timezone=Asia/Ho_Chi_Minh", "--lang=vi-VN",
		"--accept-lang=vi-VN,vi,en-US,en", "--disable-spoofing=gpu,canvas,audio,clientrects",
	} {
		if !slices.Contains(args, want) {
			t.Errorf("missing %s in %v", want, args)
		}
	}
}

func TestParseRejects(t *testing.T) {
	data, err := personas.FS.ReadFile("linux-desktop-01.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string][2]string{
		"unknown field":  {`"platform"`, `"extra": 1, "platform"`},
		"schema version": {`"schema_version": 1`, `"schema_version": 2`},
		"other OS":       {`"platform": "linux"`, `"platform": "windows"`},
		"odd pair":       {`"concurrency": 8`, `"concurrency": 7`},
		"bad timezone":   {`Asia/Ho_Chi_Minh`, `Asia/Nowhere`},
		"flag injection": {`"vi-VN"`, `"vi --no-sandbox"`},
		"spoofing typo":  {`"canvas"`, `"canvass"`},
	} {
		t.Run(name, func(t *testing.T) {
			in := strings.Replace(string(data), r[0], r[1], 1)
			if in == string(data) {
				t.Fatal("test did not change the input")
			}
			if _, err := Parse([]byte(in)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestValidateSeed(t *testing.T) {
	for seed, ok := range map[uint32]bool{0: false, 1: true, MaxSeed: true, MaxSeed + 1: false} {
		if (ValidateSeed(seed) == nil) != ok {
			t.Errorf("seed %d: want ok=%v", seed, ok)
		}
	}
}
