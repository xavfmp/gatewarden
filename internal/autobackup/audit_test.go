package autobackup

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"gatewarden/internal/store"
)

// Défauts trouvés par l'audit de sécurité de la 0.9.2.

// TestFolderLinks : un lien posé dans le dossier partagé ne fait ni écraser ni lire un
// fichier de Gatewarden.
func TestFolderLinks(t *testing.T) {
	f := mounted(t)
	victim := filepath.Join(t.TempDir(), "gatewarden.db")
	os.WriteFile(victim, []byte("précieux"), 0o600)
	const name = prefix + "0a1b2c3d-x.age"
	for _, link := range []string{name + unfinished, name} {
		if err := os.Symlink(victim, filepath.Join(f.dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	var got bytes.Buffer
	if err := f.Get(t.Context(), name, &got); err == nil || got.Len() > 0 {
		t.Error("lien suivi en lecture :", got.String())
	}
	if err := f.Put(t.Context(), name, strings.NewReader("copie"), 5); err != nil {
		t.Error(err)
	}
	if data, _ := os.ReadFile(victim); string(data) != "précieux" {
		t.Errorf("fichier écrasé : %q", data)
	}
	if err := f.Get(t.Context(), name, &got); err != nil || got.String() != "copie" {
		t.Error(got.String(), err)
	}
}

// TestS3EndlessList : une liste sans fin est refusée ; les objets étrangers sont écartés.
func TestS3EndlessList(t *testing.T) {
	pages, endless := 0, true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pages++
		fmt.Fprintf(w, "<R><Contents><Key>autre</Key></Contents><Contents><Key>%sa</Key><Size>1</Size></Contents>", prefix)
		if endless || pages == 1 {
			fmt.Fprintf(w, "<NextContinuationToken>%d</NextContinuationToken>", pages)
		}
		io.WriteString(w, "</R>")
	}))
	defer server.Close()
	d := &bucket{BackupToS3: store.BackupToS3{Endpoint: server.URL, Bucket: "b", AccessKey: "k"}, secret: "s", client: httpClient(), now: time.Now}
	if _, err := d.List(t.Context()); Code(err) != CodeCrowded || pages != maxPages {
		t.Error(pages, err)
	}
	pages, endless = 0, false
	if list, err := d.List(t.Context()); err != nil || len(list) != 2 {
		t.Error(list, err)
	}
}

// TestSFTPEndlessList : un serveur qui envoie des noms sans fin est coupé.
func TestSFTPEndlessList(t *testing.T) {
	private, _ := NewKey()
	hostPrivate, _ := NewKey()
	signer, err := ssh.ParsePrivateKey([]byte(hostPrivate))
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go endlessSFTP(l, config)
	d := &sftpServer{BackupToSFTP: store.BackupToSFTP{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "x", HostKey: hostKey(signer.PublicKey())}, key: private}
	start := time.Now()
	if _, err := d.List(t.Context()); Code(err) != CodeCrowded || time.Since(start) > 20*time.Second {
		t.Error(err, time.Since(start))
	}
}

// endlessSFTP répond à chaque demande de liste par 19 000 noms de plus.
func endlessSFTP(l net.Listener, config *ssh.ServerConfig) {
	conn, err := l.Accept()
	if err != nil {
		return
	}
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	first, ok := <-channels
	if !ok {
		return
	}
	c, asked, _ := first.Accept()
	go func() {
		for r := range asked {
			r.Reply(true, nil)
		}
	}()
	send := func(kind byte, body []byte) {
		head := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1))
		c.Write(append(append(head, kind), body...))
	}
	names := bytes.Repeat([]byte{0, 0, 0, 1, 'x', 0, 0, 0, 0, 0, 0, 0, 0}, 19000)
	for {
		var size [4]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		packet := make([]byte, binary.BigEndian.Uint32(size[:]))
		if _, err := io.ReadFull(c, packet); err != nil {
			return
		}
		switch packet[0] {
		case 1: // INIT, VERSION
			send(2, []byte{0, 0, 0, 3})
		case 11: // OPENDIR, HANDLE
			send(102, append(bytes.Clone(packet[1:5]), 0, 0, 0, 1, 'h'))
		case 12: // READDIR, NAME
			send(104, append(binary.BigEndian.AppendUint32(bytes.Clone(packet[1:5]), 19000), names...))
		default: // STATUS : réussi
			send(101, append(bytes.Clone(packet[1:5]), make([]byte, 12)...))
		}
	}
}

// crowded est une destination dont la liste est trop longue.
type crowded struct{ memory }

func (c *crowded) List(context.Context) ([]File, error) { return nil, &Error{Code: CodeCrowded} }
func (c *crowded) Size(_ context.Context, name string) (int64, error) {
	data, ok := c.files[name]
	if !ok {
		return 0, &Error{Code: CodeMissing}
	}
	return int64(len(data)), nil
}

// TestCrowdedFolder : dans un dossier trop rempli, une bonne copie est gardée et annoncée ; une
// mauvaise est retirée.
func TestCrowdedFolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "copie")
	os.WriteFile(path, []byte("contenu"), 0o600)
	d := &crowded{memory{files: map[string][]byte{}}}
	warning, err := ship(t.Context(), d, store.AutoBackup{Installation: "x"}, path, "gatewarden-x.age", 7, time.Now())
	if warning != CodeCrowded || err != nil || len(d.files) != 1 {
		t.Error(warning, err, d.files)
	}
	d = &crowded{memory{files: map[string][]byte{}, short: true}}
	if _, err := ship(t.Context(), d, store.AutoBackup{Installation: "x"}, path, "gatewarden-x.age", 7, time.Now()); err == nil || len(d.files) != 0 {
		t.Error(err, d.files)
	}
	// La vraie destination sait donner la taille d'une copie.
	real := sftpTo(t, t.TempDir())
	if err := real.Put(t.Context(), "gatewarden-y.age", strings.NewReader("abc"), 3); err != nil {
		t.Fatal(err)
	}
	if n, err := real.Size(t.Context(), "gatewarden-y.age"); n != 3 || err != nil {
		t.Error(n, err)
	}
}

// TestFolderPipe : un tube posé dans le dossier partagé ne bloque pas la destination.
func TestFolderPipe(t *testing.T) {
	f := mounted(t)
	if err := syscall.Mkfifo(filepath.Join(f.dir, "gatewarden-x.age"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := f.Get(ctx, "gatewarden-x.age", io.Discard); err == nil || ctx.Err() != nil {
		t.Error(err, ctx.Err())
	}
}
