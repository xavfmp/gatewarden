package autobackup

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"gatewarden/internal/backup"
	"gatewarden/internal/store"
)

const phrase = "une phrase secrète"

// memory est une destination en mémoire, que les tests abîment.
type memory struct {
	mu       sync.Mutex
	files    map[string][]byte
	puts     int
	fail     string // cause des échecs d'envoi
	noDelete bool
	during   func()        // appelé pendant un envoi
	short    bool          // perd le dernier octet
	hang     chan struct{} // fermé quand un envoi commence, qui attend ensuite la fin de ctx
}

func (m *memory) Put(ctx context.Context, name string, r io.ReadSeeker, size int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.puts++
	if m.during != nil {
		m.during()
	}
	if m.hang != nil {
		close(m.hang)
		<-ctx.Done()
		return failure(ctx, ctx.Err())
	}
	if m.fail != "" {
		return &Error{Code: m.fail}
	}
	data, err := io.ReadAll(r)
	if err != nil || int64(len(data)) != size {
		return &Error{Code: CodeSize}
	}
	if m.short {
		data = data[1:]
	}
	m.files[name] = data
	return nil
}

func (m *memory) List(context.Context) (list []File, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, data := range m.files {
		list = append(list, File{name, int64(len(data))})
	}
	return list, nil
}

func (m *memory) Get(context.Context, string, io.Writer) error { return nil }

func (m *memory) Delete(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.noDelete {
		return &Error{Code: CodeAuth}
	}
	delete(m.files, name)
	return nil
}

// names renvoie ce qui est rangé.
func (m *memory) names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for name := range m.files {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// bench est un service sur une vraie base, avec deux destinations en mémoire.
type bench struct {
	*Service
	t       *testing.T
	s3, dav *memory
	at      time.Time
}

func newBench(t *testing.T) *bench {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "gatewarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b := &bench{t: t, s3: &memory{files: map[string][]byte{}}, dav: &memory{files: map[string][]byte{}}, at: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)}
	b.Service = New(db, dir, "0.8.0", new(sync.Mutex), time.Minute)
	b.Service.now = func() time.Time { return b.at }
	b.open = func(_ store.AutoBackup, name string) Destination {
		return map[string]Destination{store.BackupS3: b.s3, store.BackupWebDAV: b.dav}[name]
	}
	if err := db.Tx(t.Context(), func(tx *sql.Tx) error { return store.CreateFirstUser(tx, "a@b.fr", "x") }); err != nil {
		t.Fatal(err)
	}
	b.set(func(a *store.AutoBackup) {
		a.S3.Enabled, a.WebDAV.Enabled, a.Secrets.Passphrase, a.Zone = true, true, phrase, "Europe/Paris"
	})
	return b
}

// set modifie les réglages.
func (b *bench) set(fn func(*store.AutoBackup)) {
	b.t.Helper()
	a, err := b.db.AutoBackup(b.t.Context())
	if err != nil {
		b.t.Fatal(err)
	}
	fn(&a)
	if err := b.db.Tx(b.t.Context(), func(tx *sql.Tx) error { return store.SaveAutoBackup(tx, &a, nil, b.at) }); err != nil {
		b.t.Fatal(err)
	}
}

// step avance l'horloge et fait un tour.
func (b *bench) step(d time.Duration) {
	b.t.Helper()
	b.at = b.at.Add(d)
	if err := b.round(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) state(name string) store.BackupState {
	b.t.Helper()
	states, err := b.db.BackupStates(b.t.Context())
	if err != nil {
		b.t.Fatal(err)
	}
	return states[name]
}

// TestService : écrite, relisible, rangée partout, une fois par jour, puis triée.
func TestService(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.step(0)
	b.step(time.Minute)
	if b.s3.puts != 1 || b.dav.puts != 1 {
		t.Fatal(b.s3.puts, b.dav.puts)
	}
	name := b.s3.names()[0]
	if got := b.state(store.BackupS3); got.OKName != name || got.OKSize != int64(len(b.s3.files[name])) || got.Code != "" || got.OKAt.IsZero() {
		t.Fatal(got)
	}
	if _, err := backup.Extract(bytes.NewReader(b.s3.files[name]), phrase, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(backup.TempDir(b.dataDir)); len(left) > 0 {
		t.Error("fichiers de passage oubliés", left)
	}
	b.set(func(a *store.AutoBackup) { a.Keep = store.BackupKeep{Days: 2} })
	a, _ := b.db.AutoBackup(t.Context())
	stranger, partial := Name("ffffffff", b.at.AddDate(-1, 0, 0)), Name(a.Installation, b.at)+unfinished
	b.s3.files[stranger], b.s3.files[partial] = nil, nil
	for range 3 {
		b.step(24 * time.Hour)
	}
	if got := b.s3.names(); len(got) != 3 || !slices.Contains(got, stranger) || b.s3.puts != 4 {
		t.Fatal(got, b.s3.puts)
	}
}

// TestServiceFailure : une panne ne gêne pas l'autre destination, n'efface rien, et les
// essais s'espacent.
func TestServiceFailure(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.set(func(a *store.AutoBackup) { a.Keep = store.BackupKeep{} })
	a, _ := b.db.AutoBackup(t.Context())
	for i := range 5 {
		b.s3.files[Name(a.Installation, b.at.AddDate(0, 0, -i-1))] = nil
	}
	b.s3.fail = CodeFull
	var at []int
	for i := range 160 {
		before := b.s3.puts
		b.step(time.Minute)
		if b.s3.puts > before {
			at = append(at, i)
		}
	}
	if !slices.Equal(at, []int{0, 5, 20, 80, 140}) || b.dav.puts != 1 || len(b.s3.files) != 5 {
		t.Fatal(at, b.dav.puts, len(b.s3.files))
	}
	if got := b.state(store.BackupS3); got.Code != CodeFull || !got.OKAt.IsZero() {
		t.Fatal(got)
	}
	// Réglages changés : nouvel essai aussitôt. Copie tronquée : un échec, rien d'effacé.
	b.s3.fail, b.s3.short = "", true
	b.set(func(*store.AutoBackup) {})
	b.step(time.Minute)
	if got := b.state(store.BackupS3); got.Code != CodeSize || len(b.s3.files) != 5 { // la copie incomplète est retirée
		t.Fatal(got, len(b.s3.files))
	}
	// Effacement interdit : la copie est faite, avec un avertissement.
	b.s3.short, b.s3.noDelete = false, true
	b.step(5 * time.Minute)
	if got := b.state(store.BackupS3); got.Code != "" || got.Warning != CodeKeep || got.OKAt.IsZero() {
		t.Fatal(got)
	}
}

// TestServiceClock : une horloge fausse au démarrage n'efface rien et ne fait pas sauter
// la sauvegarde suivante.
func TestServiceClock(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.set(func(a *store.AutoBackup) { a.Keep = store.BackupKeep{Days: 1} })
	b.step(0)
	right := b.at
	for _, wrong := range []time.Time{time.Unix(3600, 0), right.AddDate(8, 0, 0)} {
		before := b.s3.names()
		b.at = wrong
		b.step(0)
		b.at = right.Add(24 * time.Hour)
		puts := b.s3.puts
		b.step(0)
		if b.s3.puts != puts+1 {
			t.Error("journée sautée après", wrong)
		}
		if after := b.s3.names(); len(before) == 0 || len(after) == 0 {
			t.Error(before, after)
		}
	}
}

// TestServiceMoved : l'adresse change pendant un envoi. Sa réussite ne vaut pas pour la
// nouvelle adresse, qui reçoit la sienne au tour suivant.
func TestServiceMoved(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	moving := func(moved ...string) {
		a, _ := b.db.AutoBackup(t.Context())
		if err := b.db.Tx(t.Context(), func(tx *sql.Tx) error { return store.SaveAutoBackup(tx, &a, moved, b.at) }); err != nil {
			t.Error(err)
		}
	}
	b.s3.during = func() { moving(store.BackupS3) }
	b.step(0)
	if got := b.state(store.BackupS3); !got.OKAt.IsZero() || !b.state(store.BackupWebDAV).OKAt.Equal(b.at) {
		t.Fatal(got)
	}
	b.s3.during, b.s3.fail = func() { moving(store.BackupS3) }, CodeAuth
	b.step(time.Minute)
	if got := b.state(store.BackupS3); got.Code != "" || b.s3.puts != 2 {
		t.Fatal(got)
	}
	b.s3.during, b.s3.fail = nil, ""
	b.step(time.Minute)
	if got := b.state(store.BackupS3); got.OKAt.IsZero() || b.dav.puts != 1 {
		t.Fatal(got, b.dav.puts)
	}
}

// TestServiceBusy : jamais en même temps qu'une opération manuelle.
func TestServiceBusy(t *testing.T) {
	b := newBench(t)
	b.lock.Lock()
	b.step(0)
	if b.s3.puts != 0 || b.state(store.BackupS3).Code != "" {
		t.Fatal("n'a pas attendu")
	}
	b.lock.Unlock()
	b.step(time.Minute)
	if b.s3.puts != 1 {
		t.Fatal(b.s3.puts)
	}
}

// TestServiceRun : demande, refus d'une seconde, et arrêt rapide pendant un envoi.
func TestServiceRun(t *testing.T) {
	b := newBench(t)
	b.minute = time.Hour // seule la demande compte
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan struct{})
	go func() { b.Run(ctx); close(ended) }()
	if !b.Now() || b.Now() {
		t.Fatal("demande")
	}
	for b.Running() {
		time.Sleep(time.Millisecond)
	}
	if len(b.s3.names()) != 1 || b.state(store.BackupWebDAV).OKAt.IsZero() {
		t.Fatal(b.s3.names())
	}
	was := b.state(store.BackupS3)
	hang := make(chan struct{})
	b.s3.mu.Lock()
	b.s3.hang = hang
	b.s3.mu.Unlock()
	b.at = b.at.Add(time.Hour)
	b.Now()
	<-hang
	cancel()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("arrêt trop lent")
	}
	if got := b.state(store.BackupS3); got != was || len(b.s3.names()) != 1 {
		t.Fatal("arrêt pris pour un échec", got)
	}
}

// TestServiceOff : sans destination, rien ne se passe.
func TestServiceOff(t *testing.T) {
	b := newBench(t)
	b.set(func(a *store.AutoBackup) { a.S3.Enabled, a.WebDAV.Enabled = false, false })
	b.step(0)
	if b.s3.puts+b.dav.puts != 0 {
		t.Fatal("copie sans destination")
	}
	if _, err := os.Stat(backup.TempDir(b.dataDir)); err == nil {
		t.Error("fichiers écrits")
	}
}
