// Package persona validates personas and translates them to browser switches.
//
// The fork barely validates switch values, and a bad one can crash the renderer
// or silently expose the real value, so everything is checked here.
package persona

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // validate timezones without relying on the host

	"github.com/datvo2k/fingerprint-chromium/personas"
)

// MaxSeed is the largest usable seed. The user agent patch parses the seed as a
// signed 32-bit int, so anything larger collapses to a single value there.
const MaxSeed = 1<<31 - 1

// Persona describes one believable machine.
type Persona struct {
	SchemaVersion   int      `json:"schema_version"`
	ID              string   `json:"id"`
	Platform        string   `json:"platform"`
	Hardware        Hardware `json:"hardware"`
	Screen          Screen   `json:"screen"`
	Locale          Locale   `json:"locale"`
	DisableSpoofing []string `json:"disable_spoofing"`
}

// Hardware is what navigator reports about CPU and memory.
type Hardware struct {
	Concurrency    int `json:"concurrency"`
	DeviceMemoryGB int `json:"device_memory_gb"`
}

// Screen only supports "native" until the screen patch exists.
type Screen struct {
	Mode string `json:"mode"`
}

// Locale holds the timezone and the ordered languages.
type Locale struct {
	Timezone  string   `json:"timezone"`
	Languages []string `json:"languages"`
}

var (
	idRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	langRE = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z][a-z]{3})?(-[A-Z]{2})?$`)

	spoofable = []string{"font", "audio", "canvas", "clientrects", "gpu"}

	// Core count to plausible navigator.deviceMemory values.
	hardwarePairs = map[int][]int{
		4:  {4, 8, 16},
		6:  {8, 16, 32},
		8:  {8, 16, 32},
		12: {8, 16, 32},
		16: {16, 32},
		20: {16, 32},
		24: {16, 32},
		32: {32},
	}
)

// Load returns a built-in persona by ID, or reads a file if ref contains a
// path separator or ends in .json.
func Load(ref string) (*Persona, error) {
	var data []byte
	var err error
	if strings.ContainsRune(ref, os.PathSeparator) || strings.HasSuffix(ref, ".json") {
		data, err = os.ReadFile(ref)
	} else {
		if !idRE.MatchString(ref) {
			return nil, errors.New("invalid persona ID")
		}
		data, err = fs.ReadFile(personas.FS, ref+".json")
	}
	if err != nil {
		return nil, fmt.Errorf("load persona: %w", err)
	}
	return Parse(data)
}

// Parse decodes strictly: unknown fields are errors.
func Parse(data []byte) (*Persona, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Persona
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse persona: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("parse persona: trailing data")
	}
	return &p, p.Validate()
}

// Validate checks every field.
func (p *Persona) Validate() error {
	if p.SchemaVersion != 1 {
		return fmt.Errorf("persona: unsupported schema_version %d", p.SchemaVersion)
	}
	if !idRE.MatchString(p.ID) {
		return errors.New("persona: invalid id")
	}
	// The launcher only runs on Linux, and faking another OS is out of scope.
	if p.Platform != "linux" {
		return fmt.Errorf("persona: platform %q does not match the real OS (linux)", p.Platform)
	}
	if !slices.Contains(hardwarePairs[p.Hardware.Concurrency], p.Hardware.DeviceMemoryGB) {
		return fmt.Errorf("persona: %d cores with %d GB is not an allowed pair", p.Hardware.Concurrency, p.Hardware.DeviceMemoryGB)
	}
	if p.Screen.Mode != "native" {
		return errors.New(`persona: screen.mode must be "native"`)
	}
	if p.Locale.Timezone == "" || p.Locale.Timezone == "Local" {
		return errors.New("persona: timezone must be an IANA name")
	}
	if _, err := time.LoadLocation(p.Locale.Timezone); err != nil {
		return fmt.Errorf("persona: unknown timezone %q", p.Locale.Timezone)
	}
	if len(p.Locale.Languages) == 0 {
		return errors.New("persona: languages is empty")
	}
	for _, l := range p.Locale.Languages {
		if !langRE.MatchString(l) {
			return fmt.Errorf("persona: invalid language %q", l)
		}
	}
	for _, s := range p.DisableSpoofing {
		if !slices.Contains(spoofable, s) {
			return fmt.Errorf("persona: disable_spoofing has unknown item %q", s)
		}
	}
	return nil
}

// ValidateSeed checks a fingerprint seed.
func ValidateSeed(seed uint32) error {
	if seed == 0 || seed > MaxSeed {
		return fmt.Errorf("seed must be between 1 and %d", MaxSeed)
	}
	return nil
}

// Args returns the browser switches for this persona. Platform, CPU and memory
// are always passed: left out, the fork picks them independently from the seed.
func (p *Persona) Args(seed uint32) []string {
	args := []string{
		"--fingerprint=" + strconv.FormatUint(uint64(seed), 10),
		"--fingerprint-platform=" + p.Platform,
		"--fingerprint-hardware-concurrency=" + strconv.Itoa(p.Hardware.Concurrency),
		"--fingerprint-memory=" + strconv.Itoa(p.Hardware.DeviceMemoryGB),
		"--timezone=" + p.Locale.Timezone,
		"--lang=" + p.Locale.Languages[0],
		"--accept-lang=" + strings.Join(p.Locale.Languages, ","),
	}
	if len(p.DisableSpoofing) > 0 {
		args = append(args, "--disable-spoofing="+strings.Join(p.DisableSpoofing, ","))
	}
	return args
}
