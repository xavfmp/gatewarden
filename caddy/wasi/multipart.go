package wasi

import (
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"regexp"
	"strconv"
	_ "unsafe" // go:linkname

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Coraza garde en mémoire tout champ de formulaire multipart qui n'est pas un
// fichier, jusqu'à la taille permise pour les fichiers : quelques envois suffisent
// à épuiser la mémoire. Le lecteur ci-dessous s'arrête avant.

const (
	// limitVariable est la taille permise hors fichiers, en octets, donnée par une
	// règle de Gatewarden (voir internal/caddycfg/waf.go).
	limitVariable = "gw_body_limit"
	// partCost compte ce que coûte une partie, même vide.
	partCost = 256
)

var (
	errTooLarge = errors.New("multipart: too much data outside files")

	// fileRE reconnaît une partie que Coraza écrit à coup sûr sur disque. Toute
	// autre écriture est comptée comme un champ : dans le doute, on limite.
	fileRE = regexp.MustCompile(`^(?i:form-data); ?name=(?:"[^"\\]*"|[\w.-]+); ?filename=(?:"[^"\\]*[\pL\pN][^"\\]*"|[\w.-]*[A-Za-z0-9][\w.-]*)(?:; ?filename\*=(?i:utf-8)''(?:[\w.~-]|%[0-9A-Fa-f]{2})*[A-Za-z0-9](?:[\w.~-]|%[0-9A-Fa-f]{2})*)?$`)
)

// coraza renvoie un lecteur de corps de Coraza, qui n'a pas de fonction publique
// pour cela. Si une version future la renomme, la construction de Caddy échoue.
//
//go:linkname coraza github.com/corazawaf/coraza/v3/internal/bodyprocessors.GetBodyProcessor
func coraza(name string) (plugintypes.BodyProcessor, error)

// init remplace le lecteur multipart de Coraza par le même, limité.
func init() {
	original, err := coraza("multipart")
	if err != nil {
		panic(err)
	}
	plugins.RegisterBodyProcessor("multipart", func() plugintypes.BodyProcessor { return limited{original} })
}

// limited refuse un corps multipart dont les champs et les en-têtes dépassent
// limitVariable, puis laisse Coraza le lire. Il ne garde aucun état.
type limited struct{ plugintypes.BodyProcessor }

// ProcessRequest lit le corps. Au-delà de la limite, INBOUND_DATA_ERROR vaut 1,
// comme pour un corps trop gros.
func (l limited) ProcessRequest(r io.Reader, v plugintypes.TransactionVariables, o plugintypes.BodyProcessorOptions) error {
	values := v.TX().Get(limitVariable)
	if len(values) == 0 {
		return l.BodyProcessor.ProcessRequest(r, v, o)
	}
	limit, err := strconv.ParseInt(values[0], 10, 64)
	if err != nil {
		return err
	}
	_, params, err := mime.ParseMediaType(o.Mime)
	if err != nil || params["boundary"] == "" {
		// Illisible : Coraza le dira, sans avoir besoin de tout lire.
		return l.BodyProcessor.ProcessRequest(io.LimitReader(r, limit), v, o)
	}
	// La mesure lit chaque morceau avant Coraza, sans relire le corps du disque.
	in, out := io.Pipe()
	measured := make(chan error, 1)
	go func() {
		err := measure(in, params["boundary"], limit)
		if err == nil {
			_, err = io.Copy(io.Discard, in) // ce qui suit la dernière partie
		}
		in.CloseWithError(err)
		measured <- err
	}()
	err = l.BodyProcessor.ProcessRequest(io.TeeReader(r, out), v, o)
	out.Close()
	if errors.Is(<-measured, errTooLarge) {
		if s, ok := v.InboundDataError().(interface{ Set(string) }); ok {
			s.Set("1")
		}
		return errTooLarge
	}
	return err
}

// measure renvoie errTooLarge dès que les parties de r qui ne sont pas des
// fichiers, et les en-têtes de toutes, dépassent limit octets.
func measure(r io.Reader, boundary string, limit int64) error {
	parts := multipart.NewReader(r, boundary)
	for {
		p, err := parts.NextRawPart()
		if err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil
		}
		if err != nil {
			return err
		}
		limit -= partCost
		for name, values := range p.Header {
			for _, value := range values {
				limit -= int64(len(name) + len(value))
			}
		}
		if limit < 0 {
			return errTooLarge
		}
		if d := p.Header["Content-Disposition"]; len(d) == 1 && fileRE.MatchString(d[0]) {
			_, err = io.Copy(io.Discard, p)
		} else {
			var n int64
			n, err = io.CopyN(io.Discard, p, limit+1)
			if limit -= n; limit < 0 {
				return errTooLarge
			}
		}
		if err != nil && err != io.EOF && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
	}
}
