package identity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/datvo2k/fingerprint-chromium/internal/persona"
)

func create(t *testing.T) (Store, *Identity) {
	t.Helper()
	p, err := persona.Load("linux-desktop-01")
	if err != nil {
		t.Fatal(err)
	}
	s := Store{Root: filepath.Join(t.TempDir(), "identities")}
	i, err := s.Create(p, "test", "VN", "0a1b2c3d")
	if err != nil {
		t.Fatal(err)
	}
	return s, i
}

func TestCreateLoad(t *testing.T) {
	s, i := create(t)
	got, err := s.Load(i.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Seed != i.Seed || got.EndpointID != i.EndpointID || got.Persona.ID != i.Persona.ID {
		t.Fatalf("got %+v, want %+v", got, i)
	}
	for _, d := range []string{s.Root, s.dir(i.ID), s.DataDir(i.ID)} {
		if info, err := os.Stat(d); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s must be 0700: %v %v", d, info, err)
		}
	}
	for _, bad := range []string{"", "..", "../../etc", "ABCDEF12"} {
		if _, err := s.Load(bad); err == nil {
			t.Errorf("ID %q was accepted", bad)
		}
		if err := s.Delete(bad); err == nil {
			t.Errorf("Delete(%q) was accepted", bad)
		}
	}
}

func TestLockAndDelete(t *testing.T) {
	s, i := create(t)
	unlock, err := s.Lock(i.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lock(i.ID); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	if err := s.Delete(i.ID); !errors.Is(err, ErrLocked) {
		t.Fatalf("deleted a running identity: %v", err)
	}
	unlock()
	if err := s.Delete(i.ID); err != nil {
		t.Fatal(err)
	}
	if list, err := s.List(); err != nil || len(list) != 0 {
		t.Fatalf("still listed: %v %v", list, err)
	}
}

func TestCheckVersion(t *testing.T) {
	i := &Identity{ChromiumVersion: "150.0.7871.186"}
	for v, ok := range map[string]bool{
		"150.0.7871.186": true, "150.0.7871.200": true, "159.0.1.1": true,
		"150.0.7871.99": false, "149.0.9999.999": false, "150": false, "": false,
	} {
		if (i.CheckVersion(v) == nil) != ok {
			t.Errorf("version %q: want ok=%v", v, ok)
		}
	}
}
