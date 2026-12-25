package autobackup

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"gatewarden/internal/store"
)

// webDAV range les copies dans un dossier WebDAV, chez Nextcloud par exemple.
type webDAV struct {
	store.BackupToWebDAV
	password string
	client   *http.Client
}

// address est l'adresse de name ; vide : le dossier, avec sa barre finale.
func (d *webDAV) address(name string) string {
	return strings.TrimRight(d.URL, "/") + "/" + url.PathEscape(name)
}

// do envoie une requête et renvoie la réponse si c'est un succès, à fermer.
func (d *webDAV) do(ctx context.Context, method, address string, header map[string]string, body io.Reader, size int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return nil, &Error{Code: CodeUnreachable}
	}
	req.ContentLength = size
	req.Header.Set("User-Agent", "Gatewarden")
	for name, value := range header {
		req.Header.Set(name, value)
	}
	if d.Username != "" {
		req.SetBasicAuth(d.Username, d.password)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, failure(ctx, err)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp, nil
	}
	resp.Body.Close()
	e := &Error{Code: CodeRejected, Status: resp.StatusCode}
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		e.Code = CodeAuth
	case http.StatusNotFound, http.StatusConflict: // Conflict : le dossier parent n'existe pas
		e.Code = CodeMissing
	case http.StatusInsufficientStorage, http.StatusRequestEntityTooLarge:
		e.Code = CodeFull
	}
	return nil, e
}

// call est do, sans rien lire de la réponse.
func (d *webDAV) call(ctx context.Context, method, address string, header map[string]string, body io.Reader, size int64) error {
	resp, err := d.do(ctx, method, address, header, body, size)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Put crée le dossier s'il manque, écrit sous un nom provisoire, puis renomme.
func (d *webDAV) Put(ctx context.Context, name string, r io.ReadSeeker, size int64) error {
	if _, err := d.List(ctx); Code(err) == CodeMissing {
		if err := d.call(ctx, "MKCOL", d.address(""), nil, nil, 0); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	tmp := d.address(name + unfinished)
	err := d.call(ctx, http.MethodPut, tmp, nil, io.NopCloser(r), size)
	if err == nil {
		err = d.rename(ctx, name+unfinished, name)
	}
	if err != nil {
		// Au mieux, et vite, car Gatewarden s'arrête peut-être ; sinon au prochain tri.
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		d.Delete(clean, name+unfinished)
	}
	return err
}

// rename renomme from en to, en l'écrasant.
func (d *webDAV) rename(ctx context.Context, from, to string) error {
	target, err := url.Parse(d.address(to)) // encode les espaces et les accents tapés tels quels
	if err != nil {
		return &Error{Code: CodeUnreachable}
	}
	return d.call(ctx, "MOVE", d.address(from), map[string]string{"Destination": target.String(), "Overwrite": "T"}, nil, 0)
}

// List demande le contenu du dossier.
func (d *webDAV) List(ctx context.Context) ([]File, error) {
	const ask = `<?xml version="1.0"?><propfind xmlns="DAV:"><prop><getcontentlength/><resourcetype/></prop></propfind>`
	resp, err := d.do(ctx, "PROPFIND", d.address(""), map[string]string{"Depth": "1", "Content-Type": "application/xml"}, strings.NewReader(ask), int64(len(ask)))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var reply struct {
		Response []struct {
			Href string `xml:"DAV: href"`
			Prop []struct {
				Length     int64     `xml:"DAV: getcontentlength"`
				Collection *struct{} `xml:"DAV: resourcetype>collection"`
			} `xml:"DAV: propstat>prop"`
		} `xml:"DAV: response"`
	}
	// Une page ordinaire répond 200 à tout : seul un serveur WebDAV répond 207.
	if resp.StatusCode != http.StatusMultiStatus {
		return nil, &Error{Code: CodeRejected, Status: resp.StatusCode}
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(&reply); err != nil {
		if ctx.Err() != nil {
			return nil, failure(ctx, err)
		}
		return nil, &Error{Code: CodeRejected, Status: resp.StatusCode}
	}
	var list []File
	for _, r := range reply.Response {
		u, err := url.Parse(r.Href) // chemin seul, ou adresse complète
		if err != nil || strings.HasSuffix(u.Path, "/") {
			continue
		}
		file := File{Name: path.Base(u.Path)}
		collection := false
		for _, p := range r.Prop {
			file.Size = max(file.Size, p.Length)
			collection = collection || p.Collection != nil
		}
		if !collection && strings.HasPrefix(file.Name, prefix) {
			list = append(list, file)
		}
	}
	return list, nil
}

// Get lit un fichier.
func (d *webDAV) Get(ctx context.Context, name string, w io.Writer) error {
	resp, err := d.do(ctx, http.MethodGet, d.address(name), nil, nil, 0)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return failure(ctx, copyFile(w, resp.Body))
}

// Delete efface un fichier.
func (d *webDAV) Delete(ctx context.Context, name string) error {
	err := d.call(ctx, http.MethodDelete, d.address(name), nil, nil, 0)
	if Code(err) == CodeMissing {
		return nil
	}
	return err
}
