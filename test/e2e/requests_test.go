package e2e

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// marker est le chemin des requêtes comptées. Les secrets envoyés avec contiennent
// tous « ne-pas-garder », que run.sh cherche dans logs.db et dans les journaux.
const marker = "/chemin-de-test"

// found est une requête telle que l'API la montre.
type found struct {
	ID                                               int64
	Site, Method, Path, Query, Proto, Agent, Refused string
	Status                                           int
	Rules                                            []struct{ ID int }
}

// search cherche des requêtes.
func (s *session) search(filters string) ([]found, error) {
	resp, err := s.http.Get(admin + "/api/requests?" + filters)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var page struct{ Requests []found }
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil || resp.StatusCode != 200 {
		return nil, fmt.Errorf("recherche %s : %d %v", filters, resp.StatusCode, err)
	}
	return page.Requests, nil
}

// refused attend une requête de site arrêtée par la protection by.
func (s *session) refused(t *testing.T, site, by string) found {
	t.Helper()
	var last []found
	eventually(t, 10*time.Second, func() (err error) {
		if last, err = s.search("site=" + site + "&refused=" + by); err == nil && len(last) == 0 {
			err = fmt.Errorf("%s : aucune requête refusée par %s", site, by)
		}
		return err
	})
	return last[0]
}

// tracked vérifie que les trois requêtes de TestRequests sont retrouvées, et que les
// statistiques du site comptent autant de requêtes que la recherche.
func (s *session) tracked(t *testing.T) {
	t.Helper()
	eventually(t, 15*time.Second, func() error {
		list, err := s.search("text=" + marker)
		if err != nil {
			return err
		}
		protos := []string{}
		for _, r := range list {
			if r.Site != "traffic.test" || r.Method != "GET" || r.Path != marker || r.Query != "jeton=…" || r.Status != 404 || r.Agent != "e2e" || r.Refused != "" {
				return fmt.Errorf("%+v", r)
			}
			protos = append(protos, r.Proto)
		}
		if slices.Sort(protos); !reflect.DeepEqual(protos, []string{"HTTP/1.1", "HTTP/2.0", "HTTP/3.0"}) {
			return fmt.Errorf("protocoles : %v", protos)
		}
		all, err := s.search("site=traffic.test")
		if err != nil {
			return err
		}
		var stats struct {
			Total struct{ Requests, OK, ClientErrors, Lost int }
		}
		if code := s.security(t, "/api/stats?period=24h&site=traffic.test", &stats); code != 200 || stats.Total.Requests != len(all) || stats.Total.ClientErrors != 3 || stats.Total.OK != len(all)-3 || stats.Total.Lost != 0 {
			return fmt.Errorf("statistiques : %d %+v pour %d requêtes", code, stats, len(all))
		}
		return nil
	})
}

// TestRequests : les requêtes des trois protocoles et celles que chaque protection
// refuse se retrouvent par la recherche. CrowdSec est vu par TestCrowdSecBanned.
func TestRequests(t *testing.T) {
	if os.Getenv("E2E_PHASE") != "" {
		t.Skip("phase suivante")
	}
	s := login(t)
	s.create(t, hostFor("traffic.test", "internal", 8080))
	serves(t, internalRoots, "traffic.test", false, 200, "HTTP/2.0")
	serves(t, internalRoots, "traffic.test", true, 200, "HTTP/3.0")
	ca, err := internalRoots()
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{RootCAs: ca}
	h3 := &http3.Transport{TLSClientConfig: config.Clone()}
	defer h3.Close()
	for _, transport := range []http.RoundTripper{
		&http.Transport{TLSClientConfig: config.Clone()}, // sans HTTP/2, faute de le demander
		&http.Transport{TLSClientConfig: config.Clone(), ForceAttemptHTTP2: true},
		h3,
	} {
		req, _ := http.NewRequest("GET", "https://traffic.test"+marker+"?jeton="+url.QueryEscape("parametre-ne-pas-garder"), nil)
		req.Header.Set("User-Agent", "e2e")
		req.Header.Set("Cookie", "session=cookie-ne-pas-garder")
		req.Header.Set("Authorization", "Bearer entete-ne-pas-garder")
		req.Header.Set("Referer", "https://ailleurs.test/page?cle=provenance-ne-pas-garder")
		resp, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 { // la cible ne connaît pas ce chemin
			t.Fatal(resp.StatusCode)
		}
	}
	s.tracked(t)

	// Les sites protégés viennent de TestWAF et de TestPortal.
	r := s.refused(t, "waf.test", "waf")
	var detail found
	if code := s.security(t, fmt.Sprintf("/api/requests/%d", r.ID), &detail); code != 200 || detail.Status != 403 || len(detail.Rules) == 0 {
		t.Errorf("détail du blocage : %d %+v", code, detail)
	}
	if r := s.refused(t, "photos.site-a.test", "access"); r.Status < 300 {
		t.Errorf("site réservé : %+v", r)
	}
}
