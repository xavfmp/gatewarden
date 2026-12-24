// Package engine lance Caddy et lui envoie sa configuration par la socket Unix de
// son API d'administration.
package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// RejectedError signale que Caddy a refusé une configuration ; l'ancienne reste
// active.
type RejectedError struct{ Message string }

// Error rend le message de Caddy.
func (e *RejectedError) Error() string { return "configuration refusée : " + e.Message }

// Engine pilote un processus Caddy.
type Engine struct {
	// Stderr reçoit les journaux de Caddy ; os.Stderr si nil. À régler avant
	// Start.
	Stderr io.Writer
	// Stdout reçoit la sortie standard de Caddy, où il écrit le journal des
	// requêtes ; si nil, elle va avec Stderr. Un écrivain lent freine tous les
	// sites. À régler avant Start.
	Stdout io.Writer
	// Env complète l'environnement de Caddy (« NOM=valeur »). À régler avant Start.
	Env []string

	bin, socket string
	client      *http.Client
	cmd         *exec.Cmd
	done        chan struct{} // fermé à la mort du processus
}

// New prépare un moteur ; rien n'est lancé avant Start.
func New(bin, socket string) *Engine {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}
	return &Engine{
		bin:    bin,
		socket: socket,
		client: &http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}},
		done:   make(chan struct{}),
	}
}

// Start lance Caddy avec la configuration initial et attend que son API réponde.
// La configuration doit placer l'API sur la socket du moteur.
func (e *Engine) Start(ctx context.Context, initial []byte) error {
	dir := filepath.Dir(e.socket)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// Une socket laissée par un arrêt brutal empêcherait Caddy d'écouter.
	if err := os.Remove(e.socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file := filepath.Join(dir, "initial.json")
	if err := os.WriteFile(file, initial, 0o600); err != nil {
		return err
	}
	e.cmd = exec.Command(e.bin, "run", "--config", file)
	e.cmd.Env = append(os.Environ(), e.Env...)
	e.cmd.Stdout, e.cmd.Stderr = os.Stdout, os.Stderr
	if e.Stderr != nil {
		// La sortie standard aussi, pour qu'aucune ligne n'échappe au masque ;
		// exec sérialise les écritures quand les deux écrivains sont le même.
		e.cmd.Stdout, e.cmd.Stderr = e.Stderr, e.Stderr
	}
	if e.Stdout != nil {
		e.cmd.Stdout = e.Stdout
	}
	if err := e.cmd.Start(); err != nil {
		return err
	}
	go func() {
		e.cmd.Wait()
		close(e.done)
	}()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/config/", nil)
		if err != nil {
			return err
		}
		if resp, err := e.client.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case <-e.done:
			return errors.New("caddy s'est arrêté au démarrage, voir les journaux")
		case <-ctx.Done():
			e.cmd.Process.Kill()
			return fmt.Errorf("caddy ne répond pas : %w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Apply remplace la configuration. Un refus donne *RejectedError.
func (e *Engine) Apply(ctx context.Context, cfg []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/load", bytes.NewReader(cfg))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return fmt.Errorf("caddy injoignable : %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var reply struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &reply) != nil || reply.Error == "" {
		reply.Error = fmt.Sprintf("statut %d : %s", resp.StatusCode, body)
	}
	return &RejectedError{Message: reply.Error}
}

// CrowdSecInfo renvoie le nombre de bannissements que Caddy applique, et s'il a
// pu lire la liste depuis le dernier changement de configuration.
func (e *Engine) CrowdSecInfo(ctx context.Context) (active int, populated bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/crowdsec/info", nil)
	if err != nil {
		return 0, false, err
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("statut %d", resp.StatusCode)
	}
	var info struct {
		NumberOfActiveDecisions int
		DecisionStorePopulated  bool
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info)
	return info.NumberOfActiveDecisions, info.DecisionStorePopulated, err
}

// Running dit si le processus Caddy est vivant.
func (e *Engine) Running() bool {
	if e.cmd == nil {
		return false
	}
	select {
	case <-e.done:
		return false
	default:
		return true
	}
}

// Done est fermé quand le processus Caddy se termine.
func (e *Engine) Done() <-chan struct{} { return e.done }

// Stop demande l'arrêt à Caddy, puis le tue si ctx expire.
func (e *Engine) Stop(ctx context.Context) {
	if !e.Running() {
		return
	}
	e.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-e.done:
	case <-ctx.Done():
		e.cmd.Process.Kill()
		<-e.done
	}
}
