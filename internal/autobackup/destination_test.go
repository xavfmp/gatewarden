package autobackup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/webdav"

	"gatewarden/internal/store"
)

const id = "0123abcd"

// testDestination joue la même suite contre chaque destination.
func testDestination(t *testing.T, d Destination, foreign func(name string)) {
	t.Helper()
	ctx := t.Context()
	at := time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC)
	content := bytes.Repeat([]byte("gatewarden\x00"), 40_000)
	name := Name(id, at)
	files, err := Store(ctx, d, name, bytes.NewReader(content), int64(len(content)))
	if err != nil || !slices.Equal(files, []File{{name, int64(len(content))}}) {
		t.Fatal(files, err)
	}
	var back bytes.Buffer
	if err := d.Get(ctx, name, &back); err != nil || !bytes.Equal(back.Bytes(), content) {
		t.Fatal(back.Len(), err)
	}
	// Réécrire le même nom remplace.
	if files, err = Store(ctx, d, name, strings.NewReader("court"), 5); err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if warning, err := Try(ctx, d, id); warning != "" || err != nil {
		t.Fatal(warning, err)
	}
	foreign("photo de vacances é.jpg")
	foreign("sauvegarde.age")
	for i := range 1100 {
		foreign(Name("ffffffff", at.Add(time.Duration(i)*time.Second)))
	}
	files, err = d.List(ctx)
	own := 0
	for _, f := range files {
		if Owned(f.Name, id) {
			own++
		}
		if !strings.HasPrefix(f.Name, prefix) {
			t.Error("fichier étranger", f.Name)
		}
	}
	if err != nil || own != 1 || len(files) != 1101 {
		t.Fatal(own, len(files), err)
	}
	if err := errors.Join(d.Delete(ctx, name), d.Delete(ctx, name)); err != nil {
		t.Fatal("effacer deux fois :", err)
	}
	if err := d.Get(ctx, name, io.Discard); Code(err) != CodeMissing {
		t.Fatal(err)
	}
}

// expect vérifie la cause d'un échec, et qu'il ne cite aucun secret.
func expect(t *testing.T, what string, err error, code string) {
	t.Helper()
	if Code(err) != code {
		t.Errorf("%s : %v, attendu %s", what, err, code)
	}
	if err != nil && (strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "127.0.0.1")) {
		t.Errorf("%s : %v", what, err)
	}
}

// put envoie un petit fichier.
func put(ctx context.Context, d Destination) error {
	return d.Put(ctx, Name(id, time.Now()), strings.NewReader("x"), 1)
}

// mounted renvoie un dossier que la destination croit monté.
func mounted(t *testing.T) *folder {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "mes copies")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	mounts := filepath.Join(t.TempDir(), "mountinfo")
	line := "36 35 98:0 /mnt " + strings.ReplaceAll(dir, " ", `\040`) + " rw,noatime master:1 - ext4 /dev/x rw\n"
	if err := os.WriteFile(mounts, []byte("22 1 0:20 / / rw - overlay overlay rw\n"+line), 0o600); err != nil {
		t.Fatal(err)
	}
	return &folder{dir: dir, mounts: mounts}
}

func TestFolder(t *testing.T) {
	d := mounted(t)
	testDestination(t, d, func(name string) { os.WriteFile(filepath.Join(d.dir, name), nil, 0o600) })
	expect(t, "non monté", put(t.Context(), &folder{dir: d.dir + "/x", mounts: d.mounts}), CodeUnmounted)
	os.Mkdir(d.dir+"/"+prefix+"dossier", 0o700)
	if files, _ := d.List(t.Context()); slices.ContainsFunc(files, func(f File) bool { return strings.HasSuffix(f.Name, "dossier") }) {
		t.Error("dossier rendu")
	}
	info, _ := os.ReadDir(d.dir)
	for _, e := range info {
		if strings.HasSuffix(e.Name(), unfinished) {
			t.Error("fichier provisoire oublié", e.Name())
		}
	}
}

// blocked ne rend rien tant que release n'est pas fermé, comme un partage figé.
type blocked struct{ release chan struct{} }

func (b blocked) Seek(int64, int) (int64, error) { return 0, nil }
func (b blocked) Read([]byte) (int, error)       { <-b.release; return 0, io.EOF }

// TestFolderStuck : un partage figé est abandonné, sans empiler les appels ni laisser
// ensuite un fichier qui ait l'air d'une copie.
func TestFolderStuck(t *testing.T) {
	d := mounted(t)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	release := make(chan struct{})
	expect(t, "figé", d.Put(ctx, Name(id, time.Now()), blocked{release}, 1), CodeTimeout)
	start := time.Now()
	_, err := d.List(t.Context())
	expect(t, "encore figé", err, CodeTimeout)
	if time.Since(start) > time.Second {
		t.Error("a attendu")
	}
	close(release)
	for stuck.Load() > 0 {
		time.Sleep(time.Millisecond)
	}
	if files, err := d.List(t.Context()); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

// fakeS3 garde des objets et répond par pages de 400.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	fail    string // code d'erreur à répondre
	status  int
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status != 0 {
		w.WriteHeader(f.status)
		fmt.Fprintf(w, "<Error><Code>%s</Code><Message>secret</Message></Error>", f.fail)
		return
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/copies")
	if !ok || !strings.Contains(r.Header.Get("Authorization"), "SignedHeaders=host;x-amz-content-sha256;x-amz-date") {
		w.WriteHeader(403)
		return
	}
	key = strings.TrimPrefix(key, "/")
	switch {
	case r.Method == "PUT":
		body, _ := io.ReadAll(r.Body)
		if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != r.Header.Get("X-Amz-Content-Sha256") || int64(len(body)) != r.ContentLength {
			w.WriteHeader(400)
			return
		}
		f.objects[key] = body
	case r.Method == "DELETE":
		delete(f.objects, key)
		w.WriteHeader(204)
	case key != "":
		body, ok := f.objects[key]
		if !ok {
			w.WriteHeader(404)
			fmt.Fprint(w, "<Error><Code>NoSuchKey</Code></Error>")
			return
		}
		w.Write(body)
	default:
		type object struct {
			Key  string
			Size int
		}
		var page struct {
			XMLName               xml.Name `xml:"ListBucketResult"`
			Contents              []object
			NextContinuationToken string `xml:",omitempty"`
		}
		q := r.URL.Query()
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, q.Get("prefix")) && k > q.Get("continuation-token") {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		if len(keys) > 400 {
			keys = keys[:400]
			page.NextContinuationToken = keys[399]
		}
		for _, k := range keys {
			page.Contents = append(page.Contents, object{k, len(f.objects[k])})
		}
		xml.NewEncoder(w).Encode(page)
	}
}

// TestS3Address : le bucket est dans le chemin, sauf si l'adresse commence déjà par lui.
func TestS3Address(t *testing.T) {
	for endpoint, want := range map[string]string{
		"https://s3.gra.io.cloud.ovh.net":            "https://s3.gra.io.cloud.ovh.net/backup/x",
		"https://backup.s3.gra.io.cloud.ovh.net":     "https://backup.s3.gra.io.cloud.ovh.net/x",
		"https://backup.nyc3.digitaloceanspaces.com": "https://backup.nyc3.digitaloceanspaces.com/x",
		"http://backup.lan:9000":                     "http://backup.lan:9000/backup/x",
		"http://backup.maison.fr":                    "http://backup.maison.fr/backup/x",
	} {
		b := &bucket{BackupToS3: store.BackupToS3{Endpoint: endpoint, Bucket: "backup"}, now: time.Now}
		if req, err := b.request(t.Context(), "GET", "x", nil, nil, 0, ""); err != nil || req.URL.String() != want {
			t.Error(endpoint, req.URL, err)
		}
	}
}

func TestS3(t *testing.T) {
	fake := &fakeS3{objects: map[string][]byte{}}
	server := httptest.NewServer(fake)
	defer server.Close()
	d := Open(store.AutoBackup{S3: store.BackupToS3{Endpoint: server.URL, Region: "gra", Bucket: "copies", Prefix: "/chez moi/", AccessKey: "AK"},
		Secrets: store.BackupSecrets{S3Secret: "secret"}}, store.BackupS3)
	testDestination(t, d, func(name string) { fake.objects["chez moi/"+name] = nil })
	for code, want := range map[string]string{"SignatureDoesNotMatch": CodeAuth, "AccessDenied": CodeAuth, "RequestTimeTooSkewed": CodeClock,
		"AuthorizationHeaderMalformed": CodeRegion, "NoSuchBucket": CodeMissing, "QuotaExceeded": CodeFull} {
		fake.fail, fake.status = code, 403
		expect(t, code, put(t.Context(), d), want)
	}
	fake.fail, fake.status = "", 500
	expect(t, "500", put(t.Context(), d), CodeRejected)
}

// TestSign : exemples publiés par AWS (« Examples: Signature Calculations »).
func TestSign(t *testing.T) {
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct{ method, path, query, header, value, body, want string }{
		{"GET", "/test.txt", "", "Range", "bytes=0-9", "", "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
		{"PUT", "/test$file.text", "", "X-Amz-Storage-Class", "REDUCED_REDUNDANCY", "Welcome to Amazon S3.", "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"},
		{"GET", "/", "lifecycle", "", "", "", "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"},
		{"GET", "/", "max-keys=2&prefix=J", "", "", "", "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"},
	} {
		req := httptest.NewRequest(c.method, "https://examplebucket.s3.amazonaws.com/", nil)
		req.Header = http.Header{}
		req.URL.Path, req.URL.RawPath = c.path, escapePath(c.path)
		query, _ := url.ParseQuery(c.query)
		req.URL.RawQuery = canonicalQuery(query)
		if c.header != "" {
			req.Header.Set(c.header, c.value)
		}
		if c.body != "" {
			req.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
		}
		sum := sha256.Sum256([]byte(c.body))
		sign(req, hex.EncodeToString(sum[:]), "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", at)
		if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, "Signature="+c.want) {
			t.Errorf("%s %s?%s : %s", c.method, c.path, c.query, got)
		}
	}
	// L'adresse du bucket peut déjà contenir son nom.
	b := &bucket{BackupToS3: store.BackupToS3{Endpoint: "https://copies.s3.fr", Bucket: "copies"}, now: time.Now}
	if req, err := b.request(t.Context(), "GET", "é a", nil, nil, 0, emptyHash); err != nil || req.URL.String() != "https://copies.s3.fr/%C3%A9%20a" {
		t.Error(req, err)
	}
}

// davServer lance un serveur WebDAV en HTTPS et renvoie sa destination et son dossier.
func davServer(t *testing.T, before http.HandlerFunc) (*webDAV, string) {
	t.Helper()
	dir := t.TempDir()
	h := &webdav.Handler{Prefix: "/dav", FileSystem: webdav.Dir(dir), LockSystem: webdav.NewMemLS()}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "moi" || p != "secret" {
			w.WriteHeader(401)
			return
		}
		if before != nil {
			before(w, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	roots = x509.NewCertPool()
	roots.AddCert(server.Certificate())
	t.Cleanup(func() { roots = nil })
	d := Open(store.AutoBackup{WebDAV: store.BackupToWebDAV{URL: server.URL + "/dav/mes%20copies", Username: "moi"},
		Secrets: store.BackupSecrets{WebDAV: "secret"}}, store.BackupWebDAV)
	return d.(*webDAV), dir
}

func TestWebDAV(t *testing.T) {
	d, dir := davServer(t, nil)
	testDestination(t, d, func(name string) { os.WriteFile(filepath.Join(dir, "mes copies", name), nil, 0o600) })
	bad := *d
	bad.password = "secret2"
	expect(t, "mot de passe", put(t.Context(), &bad), CodeAuth)
	bad = *d
	bad.URL += "/a/b"
	expect(t, "parent absent", put(t.Context(), &bad), CodeMissing)
	roots = nil
	bad = *d
	bad.client = httpClient()
	expect(t, "certificat", put(t.Context(), &bad), CodeCertificate)

	for status, want := range map[int]string{507: CodeFull, 302: CodeRejected, 200: CodeRejected} {
		d, _ := davServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://ailleurs.example/secret")
			w.WriteHeader(status)
		})
		expect(t, fmt.Sprint(status), put(t.Context(), d), want)
	}
}

// TestWebDAVDestination : l'adresse du renommage est encodée, comme les autres.
func TestWebDAVDestination(t *testing.T) {
	got := ""
	d, _ := davServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "MOVE" {
			got = r.Header.Get("Destination")
		}
		w.WriteHeader(201)
		if r.Method == "PROPFIND" {
			t.Error("PROPFIND après 201")
		}
	})
	d.URL = strings.Replace(d.URL, "mes%20copies", "Mes copies é", 1)
	d.rename(t.Context(), "a.tmp", "a")
	if !strings.HasSuffix(got, "/dav/Mes%20copies%20%C3%A9/a") {
		t.Fatal(got)
	}
}

// sshServer lance un serveur SSH qui ne parle que SFTP, dans dir.
func sshServer(t *testing.T, accept ssh.PublicKey, dir string, options ...sftp.ServerOption) (address string, key string) {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() != "copies" || !bytes.Equal(k.Marshal(), accept.Marshal()) {
			return nil, errors.New("refusé")
		}
		return nil, nil
	}}
	// Comme un vrai serveur, il a plusieurs clés ; le guide compare l'empreinte ed25519.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherSigner, err := ssh.NewSignerFromKey(other)
	if err != nil {
		t.Fatal(err)
	}
	config.AddHostKey(otherSigner)
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go serveSFTP(conn, config, append(options, sftp.WithServerWorkingDirectory(dir)))
		}
	}()
	return l.Addr().String(), hostKey(signer.PublicKey())
}

// serveSFTP sert une connexion.
func serveSFTP(conn net.Conn, config *ssh.ServerConfig, options []sftp.ServerOption) {
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for c := range channels {
		channel, requests, err := c.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range requests {
				r.Reply(r.Type == "subsystem", nil)
			}
		}()
		if server, err := sftp.NewServer(channel, options...); err == nil {
			server.Serve()
		}
		channel.Close()
	}
}

// sftpTo renvoie la destination d'un serveur SSH de test.
func sftpTo(t *testing.T, dir string, options ...sftp.ServerOption) *sftpServer {
	t.Helper()
	private, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(private))
	if err != nil {
		t.Fatal(err)
	}
	address, key := sshServer(t, signer.PublicKey(), dir, options...)
	a := store.AutoBackup{SFTP: store.BackupToSFTP{Host: "127.0.0.1", User: "copies", Dir: "mes copies", HostKey: key}, Secrets: store.BackupSecrets{SSHKey: private}}
	_, port, _ := net.SplitHostPort(address)
	fmt.Sscan(port, &a.SFTP.Port)
	return Open(a, store.BackupSFTP).(*sftpServer)
}

func TestSFTP(t *testing.T) {
	dir := t.TempDir()
	d := sftpTo(t, dir)
	testDestination(t, d, func(name string) { os.WriteFile(filepath.Join(dir, "mes copies", name), nil, 0o600) })

	other, _ := NewKey()
	bad := *d
	bad.key = other
	expect(t, "clé refusée", put(t.Context(), &bad), CodeAuth)
	bad = *d
	bad.key = ""
	expect(t, "sans clé", put(t.Context(), &bad), CodeAuth)

	for what, known := range map[string]string{"inconnue": "", "changée": hostOf(other)} {
		bad = *d
		bad.HostKey = known
		err := put(t.Context(), &bad)
		expect(t, "empreinte "+what, err, CodeHostKey)
		var e *Error
		if !errors.As(err, &e) || e.HostKey != d.HostKey || !strings.HasPrefix(Fingerprint(e.HostKey), "SHA256:") || !strings.HasSuffix(Fingerprint(e.HostKey), " (ED25519)") {
			t.Error(what, e)
		}
	}
	bad = *d
	bad.Port = 1
	expect(t, "rien n'écoute", put(t.Context(), &bad), CodeUnreachable)
	expect(t, "lecture seule", put(t.Context(), sftpTo(t, dir, sftp.ReadOnly())), CodeAuth)
	if !strings.HasPrefix(PublicKey(d.key), "ssh-ed25519 ") || PublicKey("") != "" || Fingerprint("x") != "" {
		t.Error("clé publique")
	}
}

// hostOf renvoie la clé publique d'une clé privée.
func hostOf(private string) string { return strings.TrimSuffix(PublicKey(private), " gatewarden") }

// TestSFTPFrozen : un serveur qui accepte la connexion puis se tait rend la main.
func TestSFTPFrozen(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	private, _ := NewKey()
	d := &sftpServer{store.BackupToSFTP{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "x"}, private}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	expect(t, "figé", put(ctx, d), CodeTimeout)
}

// TestSFTPFrozenClose : un serveur qui se tait juste après sa dernière réponse ne retient
// pas la fermeture : plus aucune sauvegarde ne partirait, et l'arrêt attendrait.
func TestSFTPFrozenClose(t *testing.T) {
	d := sftpTo(t, t.TempDir())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var frozen atomic.Bool
	forward := func(to, from net.Conn) {
		buffer := make([]byte, 32<<10)
		for {
			n, err := from.Read(buffer)
			if err != nil {
				return
			}
			if !frozen.Load() {
				to.Write(buffer[:n])
			}
		}
	}
	real := net.JoinHostPort("127.0.0.1", strconv.Itoa(d.Port))
	go func() {
		client, err := l.Accept()
		if err != nil {
			return
		}
		server, err := net.Dial("tcp", real)
		if err != nil {
			return
		}
		go forward(server, client)
		forward(client, server)
		server.Close()
	}()
	d.Port = l.Addr().(*net.TCPAddr).Port
	_, done, err := d.open(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	frozen.Store(true)
	closed := make(chan struct{})
	go func() { done(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(closing + 3*time.Second):
		t.Fatal("fermeture bloquée")
	}
}
