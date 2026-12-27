package geoip

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Défauts trouvés par la relecture de la 0.9.1.

// zeros est un fichier sans fin de ligne.
type zeros struct{ read int }

func (z *zeros) Read(p []byte) (int, error) { z.read += len(p); return len(p), nil }

// TestBuildBounds : une ligne sans fin est refusée aussitôt, sans être gardée ni recopiée.
func TestBuildBounds(t *testing.T) {
	z := &zeros{}
	if err := Build("2026-12", z, io.Discard); err == nil || len(err.Error()) > 200 || z.read > 1<<20 {
		t.Error(z.read, err)
	}
	quoted := strings.ReplaceAll("1.0.0.0,1.0.0.255,AU\n", ",", `","`)
	if err := Build("2026-12", strings.NewReader(`"`+strings.TrimSpace(quoted)+"\"\r\n"), io.Discard); err != nil {
		t.Error("guillemets :", err)
	}
}

// TestTriedFirst : l'essai est noté avant de commencer, pour ne pas reprendre à chaque
// redémarrage un fichier qui ferait tomber Gatewarden.
func TestTriedFirst(t *testing.T) {
	dir := t.TempDir()
	var during saved
	u, now, _ := updater(t, dir, func(w http.ResponseWriter, _ *http.Request) {
		data, _ := os.ReadFile(filepath.Join(dir, stateName))
		json.Unmarshal(data, &during)
		http.Error(w, "", 500)
	})
	u.SetEnabled(true)
	u.round(t.Context())
	if during.Tried != now.Unix() || !during.Enabled {
		t.Error(during)
	}
	// Une nouvelle version de Gatewarden apporte la base : l'échec n'a plus d'objet.
	if u.State().Problem == "" {
		t.Error("échec oublié")
	}
	u.now = func() time.Time { return time.Date(2000, 1, 5, 0, 0, 0, 0, time.UTC) }
	if s := u.State(); s.Problem != "" {
		t.Error(s)
	}
}

// rows écrit n réseaux IPv4, chacun d'un autre pays que le précédent.
func rows(n int) io.Reader {
	r, w := io.Pipe()
	go func() {
		b := bufio.NewWriter(w)
		for i := range n {
			a := netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 0})
			fmt.Fprintf(b, "%s,%s,%s\n", a, netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 255}), [2]string{"FR", "DE"}[i%2])
		}
		b.Flush()
		w.Close()
	}()
	return r
}

// TestBuildLimits : trop de réseaux sont refusés ; une ligne vide ne compte pas.
func TestBuildLimits(t *testing.T) {
	in := rows(maxNetworks + 10)
	if err := Build("2026-12", in, io.Discard); err == nil || !strings.Contains(err.Error(), "trop de réseaux") {
		t.Error(err)
	}
	in.(io.Closer).Close()
	if err := Build("2026-12", strings.NewReader("1.0.0.0,1.0.0.255,AU\n\n"), io.Discard); err != nil {
		t.Error("ligne vide :", err)
	}
}
