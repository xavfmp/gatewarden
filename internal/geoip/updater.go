package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// source est le fichier gratuit de DB-IP pour un mois, tel que « 2026-12 ».
	source = "https://download.db-ip.com/free/dbip-country-lite-%MONTH%.csv.gz"
	// tickEvery est le rythme auquel Run regarde s'il y a quelque chose à faire, et
	// retryEvery l'attente entre deux essais, redémarrages compris : DB-IP est gratuit.
	tickEvery, retryEvery = 10 * time.Minute, 6 * time.Hour
	// lateDay est le jour du mois à partir duquel un fichier absent est une anomalie.
	lateDay = 4
	// downloadTime borne un téléchargement ; maxCSV borne ce qu'un fichier piégé ferait lire.
	downloadTime = 10 * time.Minute
	maxCSV       = 256 << 20
	stateName    = "state.json"
	baseName     = "countries.bin.gz"
)

// problem est la cause d'un échec, telle que l'interface la traduit.
type problem string

func (p problem) Error() string { return string(p) }

const (
	unreachable problem = "unreachable" // DB-IP ne répond pas, ou refuse
	missing     problem = "missing"     // pas de fichier pour ce mois
	unreadable  problem = "unreadable"  // fichier d'une autre forme, ou incomplet
	unwritable  problem = "unwritable"  // disque plein ou en lecture seule
)

// State est l'état de la mise à jour, tel que l'API le montre.
type State struct {
	Enabled bool   `json:"enabled"`
	Month   string `json:"month"`   // de la base utilisée, « 2026-12 »
	Running bool   `json:"running"` // téléchargement en cours ou demandé
	Tried   int64  `json:"tried"`   // dernier essai, secondes Unix ; 0 : aucun
	Problem string `json:"problem"` // pourquoi il a échoué ; vide : réussi
}

// saved est ce que garde state.json.
type saved struct {
	Enabled bool    `json:"enabled"`
	Tried   int64   `json:"tried"`
	Problem problem `json:"problem"`
}

// Updater remplace chaque mois la base livrée par celle de DB-IP, si on le demande. Tout
// tient dans un dossier à part : le perdre ramène à la base livrée, sans rien casser.
type Updater struct {
	dir    string
	url    string
	client *http.Client
	now    func() time.Time
	accept func(*DB) bool // la base est-elle entière ?
	wake   chan struct{}

	mu      sync.Mutex
	state   saved
	running bool
}

// NewUpdater lit l'état gardé dans dir, et utilise la base qui s'y trouve si elle est plus
// récente que la base livrée. Un fichier abîmé est ignoré : le prochain essai le remplace.
func NewUpdater(dir string) *Updater {
	u := &Updater{dir: dir, url: source, now: time.Now, accept: complete, wake: make(chan struct{}, 1), client: &http.Client{
		Timeout: downloadTime,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true, TLSHandshakeTimeout: 15 * time.Second,
			DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext},
		// Une autre adresse est à vérifier par un humain : sa licence peut différer.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	// Restes d'une écriture coupée par un arrêt brutal.
	leftovers, _ := filepath.Glob(filepath.Join(dir, "*.tmp"))
	for _, path := range leftovers {
		os.Remove(path)
	}
	if b, err := os.ReadFile(filepath.Join(dir, stateName)); err == nil {
		if err := json.Unmarshal(b, &u.state); err != nil {
			log.Printf("pays des visiteurs : réglage illisible, mise à jour désactivée : %v", err)
			u.state = saved{}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		log.Printf("pays des visiteurs : %v", err)
	}
	f, err := os.Open(filepath.Join(dir, baseName))
	if err != nil {
		return u
	}
	defer f.Close()
	if db, err := Read(f); err != nil {
		log.Printf("pays des visiteurs : base téléchargée illisible, celle de l'image la remplace : %v", err)
	} else if db.Month > shipped().Month {
		downloaded.Store(db)
	}
	return u
}

// complete dit si une base a la taille attendue : un fichier coupé ou vidé ferait
// disparaître des pays sans bruit.
func complete(db *DB) bool {
	return len(db.v4.starts) >= 100_000 && len(db.v6.starts) >= 50_000 && len(db.codes) > 200
}

// State renvoie l'état de la mise à jour.
func (u *Updater) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := State{Enabled: u.state.Enabled, Month: current().Month, Running: u.running, Tried: u.state.Tried, Problem: string(u.state.Problem)}
	if s.Month >= month(u.now()) {
		s.Problem = "" // une nouvelle version de Gatewarden a apporté la base manquante
	}
	return s
}

// SetEnabled active ou désactive la mise à jour. Activée, elle commence aussitôt si la
// base date d'un mois passé. Désactivée, la dernière base reçue continue de servir.
func (u *Updater) SetEnabled(enabled bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	old := u.state
	u.state = saved{Enabled: enabled}
	if err := u.save(); err != nil {
		u.state = old
		return err
	}
	if enabled && u.due() {
		u.running = true
		select {
		case u.wake <- struct{}{}:
		default:
		}
	}
	return nil
}

// save écrit l'état ; u.mu est tenu.
func (u *Updater) save() error {
	b, _ := json.Marshal(u.state)
	return replace(u.dir, stateName, func(w io.Writer) error { _, err := w.Write(b); return err })
}

// due dit s'il faut essayer maintenant ; u.mu est tenu.
func (u *Updater) due() bool {
	since := u.now().Sub(time.Unix(u.state.Tried, 0))
	// Un essai « à venir » vient d'une horloge remise à l'heure.
	return u.state.Enabled && current().Month < month(u.now()) && (since < 0 || since >= retryEvery)
}

// month est le mois de t, tel que DB-IP l'écrit.
func month(t time.Time) string { return t.UTC().Format("2006-01") }

// Run met la base à jour quand il le faut, jusqu'à la fin de ctx.
func (u *Updater) Run(ctx context.Context) {
	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-u.wake:
		case <-tick.C:
		}
		u.round(ctx)
	}
}

// round essaie une fois, si c'est le moment, et note le résultat.
func (u *Updater) round(ctx context.Context) {
	u.mu.Lock()
	due, now := u.due(), u.now()
	u.running = due
	before := u.state.Tried
	if due {
		// Noté avant d'essayer : si ce fichier faisait tomber Gatewarden, il ne serait pas
		// repris à chaque redémarrage.
		u.state.Tried = now.Unix()
		if err := u.save(); err != nil {
			log.Printf("pays des visiteurs : %v", err)
		}
	}
	u.mu.Unlock()
	if !due {
		return
	}
	err := u.update(ctx, month(now))
	u.mu.Lock()
	defer u.mu.Unlock()
	u.running = false
	if ctx.Err() != nil { // arrêt de Gatewarden : ce n'est pas un échec
		u.state.Tried = before
		if err := u.save(); err != nil {
			log.Printf("pays des visiteurs : %v", err)
		}
		return
	}
	var p problem
	if err != nil && !errors.As(err, &p) {
		p = unreachable
	}
	if p == missing && now.UTC().Day() < lateDay {
		p = "" // pas encore paru
	} else if err != nil {
		log.Printf("pays des visiteurs : mise à jour impossible : %v", err)
	} else {
		log.Printf("pays des visiteurs : base de %s installée", month(now))
	}
	u.state.Tried, u.state.Problem = now.Unix(), p
	if err := u.save(); err != nil {
		log.Printf("pays des visiteurs : %v", err)
	}
}

// update télécharge la base du mois wanted, la vérifie, l'enregistre puis l'utilise.
func (u *Updater) update(ctx context.Context, wanted string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", strings.ReplaceAll(u.url, "%MONTH%", wanted), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Gatewarden") // sans version, ni rien qui désigne cette machine
	resp, err := u.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return missing
	} else if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("DB-IP répond %s", resp.Status)
	}
	in := &watched{r: resp.Body}
	z, err := gzip.NewReader(in)
	if err != nil {
		return in.cause(err)
	}
	var built bytes.Buffer
	csv := &io.LimitedReader{R: z, N: maxCSV}
	if err := Build(wanted, csv, &built); err != nil {
		return in.cause(err)
	} else if csv.N == 0 {
		return fmt.Errorf("%w : fichier trop gros", unreadable)
	}
	db, err := Read(bytes.NewReader(built.Bytes()))
	if err != nil {
		return fmt.Errorf("%w : %v", unreadable, err)
	} else if !u.accept(db) {
		return fmt.Errorf("%w : %d réseaux IPv4, %d IPv6, %d pays", unreadable, len(db.v4.starts), len(db.v6.starts), len(db.codes)-1)
	}
	if err := replace(u.dir, baseName, func(w io.Writer) error { _, err := w.Write(built.Bytes()); return err }); err != nil {
		return fmt.Errorf("%w : %v", unwritable, err)
	}
	downloaded.Store(db)
	return nil
}

// watched retient une erreur du réseau, pour la distinguer d'un mauvais fichier.
type watched struct {
	r   io.Reader
	err error
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if err != nil && err != io.EOF {
		w.err = err
	}
	return n, err
}

// cause renvoie l'erreur du réseau s'il y en a eu une ; sinon, le fichier est en tort.
func (w *watched) cause(err error) error {
	if w.err != nil {
		return w.err
	}
	return fmt.Errorf("%w : %v", unreadable, err)
}

// replace écrit le fichier name de dir en entier, ou laisse l'ancien.
func replace(dir, name string, write func(io.Writer) error) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // sans effet une fois renommé
	if err := errors.Join(write(f), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
