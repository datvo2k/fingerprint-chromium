package wireguard

import (
	"fmt"
	"strings"
	"testing"
)

const (
	priv = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	pub  = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	good = "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32, fd00::2/128\nDNS = 10.2.0.1\n\n" +
		"[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n"
)

func TestParseGood(t *testing.T) {
	c, err := Parse(strings.NewReader("# comment\n" + good))
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasIPv6() || c.MTU != 1420 || c.Keepalive != 25 || len(c.DNS) != 1 {
		t.Fatalf("unexpected config: %+v", c)
	}
	if len(c.ID()) != 8 || len(c.KeyFingerprint()) != 64 {
		t.Fatalf("bad id %q or fingerprint %q", c.ID(), c.KeyFingerprint())
	}
	again, err := Parse(strings.NewReader(c.Render()))
	if err != nil {
		t.Fatalf("rendered config does not parse: %v", err)
	}
	if again.ID() != c.ID() || again.SetConf() != c.SetConf() {
		t.Fatal("render is not a round trip")
	}
	if strings.Contains(c.SetConf(), "DNS") || strings.Contains(c.SetConf(), "Address") {
		t.Fatal("SetConf contains keys that wg does not understand")
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"postup":          strings.Replace(good, "DNS =", "PostUp = touch /tmp/x\nDNS =", 1),
		"PREDOWN case":    strings.Replace(good, "DNS =", "PREDOWN = x\nDNS =", 1),
		"hook in peer":    good + "PostUp = x\n",
		"unknown key":     strings.Replace(good, "DNS =", "Table = off\nDNS =", 1),
		"no default":      strings.Replace(good, "0.0.0.0/0", "10.0.0.0/8", 1),
		"no dns":          strings.Replace(good, "DNS = 10.2.0.1\n", "", 1),
		"dns search":      strings.Replace(good, "DNS = 10.2.0.1", "DNS = corp.local", 1),
		"bad key":         strings.Replace(good, priv, "abc", 1),
		"two peers":       good + "[Peer]\nPublicKey = " + pub + "\n",
		"dup private key": strings.Replace(good, "DNS =", "PrivateKey = "+priv+"\nDNS =", 1),
		"endpoint option": strings.Replace(good, "vpn.example.com", "-oops", 1),
		"no port":         strings.Replace(good, ":51820", "", 1),
		"empty":           "",
		"too large":       good + strings.Repeat("# padding\n", 8000),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(in)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestSecretsAreNotPrinted(t *testing.T) {
	c, err := Parse(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(f, *c), priv) {
			t.Fatalf("%s leaks the private key", f)
		}
	}
	// A key pasted on the wrong line must not end up in the error.
	for _, bad := range []string{"[Interface]\n" + priv, "[Interface]\nPrivateKey = x" + priv, "[Interface]\n" + priv + " = 1"} {
		_, err := Parse(strings.NewReader(bad))
		if err == nil || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(priv[:20])) {
			t.Fatalf("missing error or leaked key: %v", err)
		}
	}
}
