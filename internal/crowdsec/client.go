// Package crowdsec interroge CrowdSec, qui décide des adresses à bannir. Sa clé
// ne permet que la lecture : lever un bannissement se fait avec cscli.
package crowdsec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

// State est l'état de la liaison avec CrowdSec.
type State string

// États possibles.
const (
	Disabled    State = "disabled" // non réglé
	OK          State = "ok"
	Unreachable State = "unreachable"
	BadKey      State = "bad_key"
)

const (
	defaultTimeout = 3 * time.Second
	maxReply       = 1 << 20
	maxBans        = 200
)

// errBadKey : CrowdSec répond, mais refuse la clé.
var errBadKey = errors.New("clé refusée par CrowdSec")

// Client s'adresse à l'API locale de CrowdSec. nil : CrowdSec n'est pas réglé.
type Client struct {
	URL, Key string
	Timeout  time.Duration // 3 s si 0
}

// Ban est une adresse, ou une plage, bannie jusqu'à Until (secondes Unix).
type Ban struct {
	Address string `json:"address"`
	Reason  string `json:"reason"`
	Until   int64  `json:"until"`
}

// decisions demande des décisions et passe la réponse à read.
func (c *Client) decisions(ctx context.Context, query string, read func(io.Reader) error) error {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.URL, "/")+"/v1/decisions?"+query, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Api-Key", c.Key)
	client := http.Client{
		// Ni proxy de l'environnement, ni redirection : la clé ne va qu'à CrowdSec.
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return read(io.LimitReader(resp.Body, maxReply))
	case http.StatusForbidden, http.StatusUnauthorized:
		return errBadKey
	}
	return fmt.Errorf("CrowdSec répond %d", resp.StatusCode)
}

// State vérifie que CrowdSec répond et accepte la clé.
func (c *Client) State(ctx context.Context) State {
	if c == nil {
		return Disabled
	}
	// Une adresse réservée à la documentation : la réponse est vide.
	err := c.decisions(ctx, "ip=192.0.2.1", func(io.Reader) error { return nil })
	switch {
	case err == nil:
		return OK
	case errors.Is(err, errBadKey):
		return BadKey
	}
	return Unreachable
}

// Bans renvoie les bannissements décidés ici, par CrowdSec ou à la main, sans
// ceux de la liste communautaire ; 200 au plus.
func (c *Client) Bans(ctx context.Context, now time.Time) ([]Ban, error) {
	bans := []Ban{}
	if c == nil {
		return bans, nil
	}
	err := c.decisions(ctx, "origins=crowdsec,cscli", func(r io.Reader) error {
		dec := json.NewDecoder(r)
		first, err := dec.Token()
		if err != nil || first == nil { // « null » : aucune décision
			return err
		}
		if first != json.Delim('[') {
			return errors.New("réponse inattendue de CrowdSec")
		}
		for len(bans) < maxBans && dec.More() {
			var d struct{ Duration, Scenario, Scope, Type, Value string }
			if err := dec.Decode(&d); err != nil {
				return err
			}
			left, err := time.ParseDuration(d.Duration)
			if err != nil || d.Type != "ban" || !address(d.Value) {
				continue
			}
			bans = append(bans, Ban{Address: d.Value, Reason: d.Scenario, Until: now.Add(left).Unix()})
		}
		return nil
	})
	return bans, err
}

// address dit si s est une adresse IP ou une plage. L'interface la place dans une
// commande à copier : rien d'autre ne doit y entrer.
func address(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}

// Le nombre de requêtes à partir duquel SharedAddress se prononce, et la fin du
// journal qu'elle lit.
const (
	minRequests = 50
	tailSize    = 256 << 10
)

// SharedAddress renvoie l'adresse privée dont viennent toutes les dernières
// requêtes du journal d'accès file, ou "". C'est le signe d'un intermédiaire
// (passerelle de Docker, proxy en amont) : CrowdSec ne distingue alors pas les
// visiteurs.
func SharedAddress(file string) string {
	f, err := os.Open(file)
	if err != nil {
		return ""
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > tailSize {
		f.Seek(-tailSize, io.SeekEnd)
	}
	data, err := io.ReadAll(io.LimitReader(f, tailSize))
	if err != nil {
		return ""
	}
	shared, requests := "", 0
	lines := bufio.NewScanner(bytes.NewReader(data))
	lines.Buffer(nil, tailSize+1)
	for lines.Scan() {
		var e struct {
			Request struct {
				ClientIP string `json:"client_ip"`
			} `json:"request"`
		}
		if json.Unmarshal(lines.Bytes(), &e) != nil || e.Request.ClientIP == "" {
			continue // début de ligne coupé
		}
		ip, err := netip.ParseAddr(e.Request.ClientIP)
		if err != nil || !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) || (shared != "" && shared != ip.String()) {
			return ""
		}
		shared = ip.String()
		requests++
	}
	if requests < minRequests {
		return ""
	}
	return shared
}
