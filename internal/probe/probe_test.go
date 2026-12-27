package probe

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExitIP(t *testing.T) {
	for body, ok := range map[string]bool{"203.0.113.7\n": true, "<html>": false, "": false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, body)
		}))
		ip, _, err := ExitIP(t.Context(), srv.URL)
		srv.Close()
		if (err == nil) != ok || (ok && ip.String() != "203.0.113.7") {
			t.Errorf("body %q: ip=%v err=%v", body, ip, err)
		}
	}
}
