package autobackup

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"gatewarden/internal/store"
)

// bucket range les copies dans un stockage compatible S3.
type bucket struct {
	store.BackupToS3
	secret string
	client *http.Client
	now    func() time.Time
}

// emptyHash est l'empreinte d'un corps vide.
const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// folder est le dossier des copies dans le bucket, terminé par « / » ; vide : la racine.
func (b *bucket) folder() string {
	if p := strings.Trim(b.Prefix, "/"); p != "" {
		return p + "/"
	}
	return ""
}

// request prépare une requête signée sur l'objet key ; vide : le bucket lui-même.
func (b *bucket) request(ctx context.Context, method, key string, query url.Values, body io.Reader, size int64, hash string) (*http.Request, error) {
	u, err := url.Parse(b.Endpoint)
	if err != nil {
		return nil, &Error{Code: CodeUnreachable}
	}
	u.Path = "/" + key
	// Le bucket est dans le chemin, ce que tous les services comprennent, sauf si
	// l'adresse saisie commence déjà par son nom.
	// Le reste doit alors ressembler à un service : « copies.lan » est une machine.
	if rest, ok := strings.CutPrefix(u.Hostname(), b.Bucket+"."); !ok || !strings.HasPrefix(rest, "s3") && strings.Count(rest, ".") < 2 {
		u.Path = "/" + b.Bucket + u.Path
	}
	u.RawPath = escapePath(u.Path)
	u.RawQuery = canonicalQuery(query)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, &Error{Code: CodeUnreachable}
	}
	req.ContentLength = size
	region := b.Region
	if region == "" {
		region = "us-east-1"
	}
	sign(req, hash, b.AccessKey, b.secret, region, b.now())
	req.Header.Set("User-Agent", "Gatewarden")
	return req, nil
}

// escapePath encode un chemin comme S3 l'attend : tout, sauf les lettres sans accent, les
// chiffres et « -_.~/ ».
func escapePath(p string) string {
	var out strings.Builder
	for _, c := range []byte(p) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~/", c) >= 0 {
			out.WriteByte(c)
		} else {
			out.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return out.String()
}

// canonicalQuery encode query, triée.
func canonicalQuery(query url.Values) string { return strings.ReplaceAll(query.Encode(), "+", "%20") }

// sign ajoute à req la signature AWS version 4. Le secret n'y figure pas : elle ne vaut
// que pour cette requête, pendant quelques minutes. Tous les en-têtes déjà présents sont
// signés. Voir « Signature Calculations for the Authorization Header » chez AWS.
func sign(req *http.Request, hash, accessKey, secret, region string, now time.Time) {
	now = now.UTC()
	at, day := now.Format("20060102T150405Z"), now.Format("20060102")
	req.Header.Set("X-Amz-Date", at)
	req.Header.Set("X-Amz-Content-Sha256", hash)
	headers := map[string]string{"host": req.URL.Host}
	for name := range req.Header {
		headers[strings.ToLower(name)] = strings.TrimSpace(req.Header.Get(name))
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	slices.Sort(names)
	var canonical strings.Builder
	canonical.WriteString(req.Method + "\n" + req.URL.EscapedPath() + "\n" + req.URL.RawQuery + "\n")
	for _, name := range names {
		canonical.WriteString(name + ":" + headers[name] + "\n")
	}
	signed := strings.Join(names, ";")
	canonical.WriteString("\n" + signed + "\n" + hash)

	scope := day + "/" + region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canonical.String()))
	key := []byte("AWS4" + secret)
	for _, part := range []string{day, region, "s3", "aws4_request", "AWS4-HMAC-SHA256\n" + at + "\n" + scope + "\n" + hex.EncodeToString(sum[:])} {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(part))
		key = mac.Sum(nil)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+",SignedHeaders="+signed+",Signature="+hex.EncodeToString(key))
}

// do envoie une requête et renvoie la réponse si c'est un succès, à fermer.
func (b *bucket) do(ctx context.Context, req *http.Request) (*http.Response, error) {
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, failure(ctx, err)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp, nil
	}
	defer resp.Body.Close()
	var reply struct{ Code string }
	xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&reply) // sans corps lisible, le statut suffit
	e := &Error{Code: CodeRejected, Status: resp.StatusCode}
	switch reply.Code {
	case "RequestTimeTooSkewed":
		e.Code = CodeClock
	case "AuthorizationHeaderMalformed", "PermanentRedirect", "TemporaryRedirect", "IllegalLocationConstraintException":
		e.Code = CodeRegion
	case "NoSuchBucket", "NoSuchKey", "InvalidBucketName":
		e.Code = CodeMissing
	case "QuotaExceeded", "XMinioStorageFull", "XAmzStorageFull", "InsufficientCapacity":
		e.Code = CodeFull
	default:
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			e.Code = CodeAuth
		case http.StatusNotFound:
			e.Code = CodeMissing
		case http.StatusInsufficientStorage:
			e.Code = CodeFull
		case http.StatusMovedPermanently, http.StatusTemporaryRedirect:
			e.Code = CodeRegion
		}
	}
	return nil, e
}

// Put envoie l'objet ; S3 ne le montre qu'une fois entier.
func (b *bucket) Put(ctx context.Context, name string, r io.ReadSeeker, size int64) error {
	sum := sha256.New()
	if _, err := io.Copy(sum, r); err != nil {
		return err
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return err
	}
	req, err := b.request(ctx, http.MethodPut, b.folder()+name, nil, io.NopCloser(r), size, hex.EncodeToString(sum.Sum(nil)))
	if err != nil {
		return err
	}
	resp, err := b.do(ctx, req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// maxPages et maxNames bornent une liste : un serveur qui n'en finirait pas épuiserait la
// mémoire. Même avec les restes d'autres installations, vingt mille noms suffisent.
const (
	maxPages = 20
	maxNames = 20_000
)

// List demande les noms, par pages de mille au plus.
func (b *bucket) List(ctx context.Context) ([]File, error) {
	var list []File
	token := ""
	for range maxPages {
		query := url.Values{"list-type": {"2"}, "prefix": {b.folder() + prefix}, "delimiter": {"/"}}
		if token != "" {
			query.Set("continuation-token", token)
		}
		req, err := b.request(ctx, http.MethodGet, "", query, nil, 0, emptyHash)
		if err != nil {
			return nil, err
		}
		resp, err := b.do(ctx, req)
		if err != nil {
			return nil, err
		}
		var page struct {
			Contents []struct {
				Key  string
				Size int64
			}
			NextContinuationToken string
		}
		err = xml.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(&page)
		resp.Body.Close()
		if err != nil {
			if ctx.Err() != nil {
				return nil, failure(ctx, err)
			}
			return nil, &Error{Code: CodeRejected, Status: resp.StatusCode}
		}
		for _, c := range page.Contents {
			if name := strings.TrimPrefix(c.Key, b.folder()); strings.HasPrefix(name, prefix) {
				list = append(list, File{name, c.Size})
			}
		}
		if len(list) > maxNames {
			return nil, &Error{Code: CodeCrowded}
		}
		if page.NextContinuationToken == "" || page.NextContinuationToken == token {
			return list, nil
		}
		token = page.NextContinuationToken
	}
	return nil, &Error{Code: CodeCrowded}
}

// Get lit un objet.
func (b *bucket) Get(ctx context.Context, name string, w io.Writer) error {
	req, err := b.request(ctx, http.MethodGet, b.folder()+name, nil, nil, 0, emptyHash)
	if err != nil {
		return err
	}
	resp, err := b.do(ctx, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return failure(ctx, copyFile(w, resp.Body))
}

// Delete efface un objet ; S3 répond un succès s'il n'existe pas.
func (b *bucket) Delete(ctx context.Context, name string) error {
	req, err := b.request(ctx, http.MethodDelete, b.folder()+name, nil, nil, 0, emptyHash)
	if err != nil {
		return err
	}
	resp, err := b.do(ctx, req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
