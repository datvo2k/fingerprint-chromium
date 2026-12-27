// Package identity stores identities: a seed, a persona, an endpoint and a data-dir
// that always belong together.
package identity

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/datvo2k/fingerprint-chromium/internal/persona"
)

// PasswordStore is fixed when an identity is created: switching it later can
// make existing cookies undecryptable.
const PasswordStore = "basic"

// ErrLocked means that the data-dir is already open.
var ErrLocked = errors.New("identity is already running")

var idRE = regexp.MustCompile(`^[0-9a-f]{8}$`)

// Identity is stored as identity.json. The persona is embedded, so later edits
// to a template do not change existing identities.
type Identity struct {
	SchemaVersion   int              `json:"schema_version"`
	ID              string           `json:"id"`
	Label           string           `json:"label,omitempty"`
	Seed            uint32           `json:"seed"`
	Persona         *persona.Persona `json:"persona"`
	Country         string           `json:"country,omitempty"`
	EndpointID      string           `json:"endpoint_id"`
	PasswordStore   string           `json:"password_store"`
	CreatedAt       time.Time        `json:"created_at"`
	LastUsedAt      time.Time        `json:"last_used_at,omitzero"`
	ChromiumVersion string           `json:"chromium_version,omitempty"`
}

// Store keeps one directory per identity under Root.
type Store struct{ Root string }

// Create makes a new identity with a random ID and seed.
func (s Store) Create(p *persona.Persona, label, country, endpointID string) (*Identity, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw := make([]byte, 4)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	n, err := rand.Int(rand.Reader, big.NewInt(persona.MaxSeed))
	if err != nil {
		return nil, err
	}
	id := &Identity{
		SchemaVersion: 1,
		ID:            hex.EncodeToString(raw),
		Label:         label,
		Seed:          uint32(n.Int64()) + 1,
		Persona:       p,
		Country:       country,
		EndpointID:    endpointID,
		PasswordStore: PasswordStore,
		CreatedAt:     time.Now().UTC().Truncate(time.Second),
	}
	if err := os.MkdirAll(s.Root, 0o700); err != nil {
		return nil, err
	}
	// Mkdir, not MkdirAll: an ID collision must fail.
	if err := os.Mkdir(s.dir(id.ID), 0o700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(s.DataDir(id.ID), 0o700); err != nil {
		return nil, err
	}
	return id, s.Save(id)
}

// Load reads and validates an identity.
func (s Store) Load(id string) (*Identity, error) {
	if !idRE.MatchString(id) {
		return nil, errors.New("invalid identity ID")
	}
	f, err := os.Open(filepath.Join(s.dir(id), "identity.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("identity %s does not exist", id)
	} else if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var i Identity
	if err := dec.Decode(&i); err != nil {
		return nil, fmt.Errorf("identity %s: %w", id, err)
	}
	switch {
	case i.SchemaVersion != 1:
		err = fmt.Errorf("unsupported schema_version %d", i.SchemaVersion)
	case i.ID != id:
		err = errors.New("ID does not match its directory")
	case i.Persona == nil:
		err = errors.New("missing persona")
	case !idRE.MatchString(i.EndpointID):
		err = errors.New("invalid endpoint_id")
	case i.PasswordStore != PasswordStore:
		err = errors.New("unsupported password_store")
	default:
		err = errors.Join(persona.ValidateSeed(i.Seed), i.Persona.Validate())
	}
	if err != nil {
		return nil, fmt.Errorf("identity %s: %w", id, err)
	}
	return &i, nil
}

// List loads all identities. One broken identity makes it fail, because its
// endpoint could otherwise be handed to someone else.
func (s Store) List() ([]*Identity, error) {
	entries, err := os.ReadDir(s.Root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var list []*Identity
	for _, e := range entries {
		if !e.IsDir() || !idRE.MatchString(e.Name()) {
			continue
		}
		i, err := s.Load(e.Name())
		if err != nil {
			return nil, err
		}
		list = append(list, i)
	}
	return list, nil
}

// Save writes identity.json atomically.
func (s Store) Save(i *Identity) error {
	data, err := json.MarshalIndent(i, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir(i.ID), "identity.json")
	if err := os.WriteFile(path+".tmp", append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// Lock guards the data-dir until the returned function is called or the
// process exits.
func (s Store) Lock(id string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(s.dir(id), "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// Delete removes an identity and its data-dir. It refuses while it is running.
// Nothing else in the launcher deletes a data-dir.
func (s Store) Delete(id string) error {
	if !idRE.MatchString(id) {
		return errors.New("invalid identity ID")
	}
	unlock, err := s.Lock(id)
	if err != nil {
		return err
	}
	defer unlock()
	return os.RemoveAll(s.dir(id))
}

// DataDir is the --user-data-dir of an identity.
func (s Store) DataDir(id string) string { return filepath.Join(s.dir(id), "data") }

func (s Store) dir(id string) string { return filepath.Join(s.Root, id) }

// CheckVersion refuses to open a profile with an older browser than the one that
// last used it, because Chromium does not support downgrades.
func (i *Identity) CheckVersion(current string) error {
	cur, err := parseVersion(current)
	if err != nil {
		return err
	}
	if i.ChromiumVersion == "" {
		return nil
	}
	last, err := parseVersion(i.ChromiumVersion)
	if err != nil {
		return err
	}
	for n := range cur {
		if cur[n] != last[n] {
			if cur[n] < last[n] {
				return fmt.Errorf("browser %s is older than %s, which last used this identity", current, i.ChromiumVersion)
			}
			break
		}
	}
	return nil
}

func parseVersion(s string) (v [4]int, err error) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return v, fmt.Errorf("invalid Chromium version %q", s)
	}
	for n, p := range parts {
		if v[n], err = strconv.Atoi(p); err != nil || v[n] < 0 {
			return v, fmt.Errorf("invalid Chromium version %q", s)
		}
	}
	return v, nil
}
