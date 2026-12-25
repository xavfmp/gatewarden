// Package tunnel tient les deux bouts d'un tunnel WireGuard : Gateway chez
// Gatewarden, Agent dans un connecteur. Chacun garde le tunnel en mémoire
// (wireguard-go et la pile réseau de gVisor) : ni interface réseau, ni droit
// particulier.
//
// Dans le tunnel, Gatewarden ouvre une connexion TCP par connexion relayée. Il dit
// sur une ligne ce qu'il veut joindre, le connecteur répond sur une ligne, puis les
// octets passent tels quels. Une connexion de contrôle, permanente, dit à chacun que
// l'autre est là. Le connecteur n'ouvre jamais rien vers Gatewarden.
package tunnel

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"regexp"
	"time"
)

const (
	protocolVersion = 1
	agentPort       = 1    // port d'écoute du connecteur, dans le tunnel
	mtu             = 1380 // passe aussi sur une ligne PPPoE et en IPv6
	maxLine         = 4096 // d'une demande ou d'une réponse
)

// Délais. Voir aussi silence, dans lively.go.
const (
	answerDelay  = 5 * time.Second
	pingInterval = 5 * time.Second
)

// Réseaux d'une demande.
const (
	networkControl = "control"
	networkTCP     = "tcp"
	networkUDP     = "udp"
)

// request est ce que Gatewarden demande au connecteur.
type request struct {
	V       int    `json:"v"`
	Network string `json:"network"`
	Target  string `json:"target,omitempty"` // hôte:port, vu du connecteur
}

// response est ce que le connecteur répond.
type response struct {
	V        int    `json:"v"`
	Error    string `json:"error,omitempty"`    // un des codes ci-dessous
	Port     int    `json:"port,omitempty"`     // en UDP : port de la session, dans le tunnel
	Version  string `json:"version,omitempty"`  // du connecteur
	Instance string `json:"instance,omitempty"` // distingue deux connecteurs au même jeton
}

// Raisons pour lesquelles une cible n'est pas jointe. L'interface les traduit.
const (
	CodeOffline     = "connector_offline"  // le connecteur ne répond pas
	CodeRefused     = "target_refused"     // rien n'écoute sur ce port
	CodeUnknownName = "target_unknown"     // nom introuvable, vu du connecteur
	CodeTimeout     = "target_timeout"     // aucune réponse
	CodeUnreachable = "target_unreachable" // autre échec du réseau distant
	CodeNotAllowed  = "target_not_allowed" // exclu par GATEWARDEN_ALLOW
	CodeBusy        = "connector_busy"     // trop de connexions à la fois
	CodeProtocol    = "connector_protocol" // réponse incomprise
)

// codes sont ceux qu'un connecteur peut renvoyer ; tout autre vaut CodeProtocol.
var codes = map[string]bool{CodeRefused: true, CodeUnknownName: true, CodeTimeout: true, CodeUnreachable: true, CodeNotAllowed: true, CodeBusy: true}

// TargetError dit pourquoi une cible n'a pas été jointe.
type TargetError struct{ Code string }

// Error renvoie le code.
func (e *TargetError) Error() string { return e.Code }

// wordRE borne ce qu'un connecteur dit de lui-même, et que l'interface affiche :
// sa version, et son nom tiré au sort, où « _ » est permis (voir auth.NewToken).
var wordRE = regexp.MustCompile(`^[0-9A-Za-z._+-]{1,40}$`)

// word renvoie s s'il est présentable, sinon "".
func word(s string) string {
	if wordRE.MatchString(s) {
		return s
	}
	return ""
}

// writeLine envoie v en JSON, sur une ligne.
func writeLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

// newReader lit au plus maxLine octets d'avance : une ligne plus longue est une erreur.
func newReader(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, maxLine) }

// readLine lit une ligne de JSON dans v. r vient de newReader.
func readLine(r *bufio.Reader, v any) error {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return err
	}
	return json.Unmarshal(line, v)
}

// readResponse lit la réponse du connecteur et la vérifie.
func readResponse(r *bufio.Reader) (response, error) {
	var out response
	if err := readLine(r, &out); err != nil {
		var network net.Error
		if errors.As(err, &network) && network.Timeout() {
			return out, &TargetError{CodeOffline}
		}
		return out, &TargetError{CodeProtocol}
	}
	switch {
	case out.V != protocolVersion || out.Port < 0 || out.Port > 65535:
		return out, &TargetError{CodeProtocol}
	case out.Error != "" && !codes[out.Error]:
		return out, &TargetError{CodeProtocol}
	case out.Error != "":
		return out, &TargetError{out.Error}
	}
	return out, nil
}

// halfCloser est une connexion dont on peut fermer un seul sens.
type halfCloser interface {
	net.Conn
	CloseWrite() error
}

// pipe relaie a et b dans les deux sens jusqu'à la fin des deux, ou à une erreur, puis
// ferme les deux. fromB lit b : une partie de ses octets a pu être lue d'avance.
func pipe(a, b halfCloser, fromB io.Reader) {
	done := make(chan struct{})
	forward := func(dst halfCloser, src io.Reader) {
		if _, err := io.Copy(dst, src); err != nil {
			a.Close()
			b.Close()
			return
		}
		dst.CloseWrite()
	}
	go func() {
		defer close(done)
		forward(b, a)
	}()
	forward(a, fromB)
	<-done
	a.Close()
	b.Close()
}
