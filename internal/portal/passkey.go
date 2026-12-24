package portal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"gatewarden/internal/directory"
	"gatewarden/internal/store"
)

// Passkeys (WebAuthn). Chaque création et chaque connexion répond à un défi du
// portail. Le défi en cours est confié au navigateur, dans un cookie signé : des
// inconnus peuvent en demander sans remplir la mémoire. Seuls les défis déjà
// relevés sont retenus, le temps qu'ils expirent.

const (
	challengeTime  = 5 * time.Minute
	maxPasskeys    = 10
	maxPasskeyName = 60 // en caractères

	// PasskeyCookie porte le défi en cours.
	PasskeyCookie = "__Host-gw_passkey"
)

var (
	errChallenge   = errors.New("défi absent, expiré ou déjà utilisé")
	errTooMany     = errors.New("trop de passkeys")
	errLastMeans   = errors.New("dernier moyen de connexion")
	errPasskeyGone = errors.New("passkey refusée")
)

// challenges signe les défis et retient ceux qui ont servi.
type challenges struct {
	now  func() time.Time
	key  []byte // tirée à chaque démarrage
	mu   sync.Mutex
	used map[string]time.Time // défi relevé : son échéance
}

// newChallenges crée un ensemble vide utilisant l'horloge now.
func newChallenges(now func() time.Time) *challenges {
	key := make([]byte, 32)
	rand.Read(key)
	return &challenges{now: now, key: key, used: map[string]time.Time{}}
}

// sealed est le contenu du cookie.
type sealed struct {
	Kind    string // register ou login
	Session webauthn.SessionData
}

// sign renvoie la signature de payload.
func (c *challenges) sign(payload string) string {
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// seal renvoie le cookie du défi s.
func (c *challenges) seal(kind string, s *webauthn.SessionData) (string, error) {
	s.Expires = c.now().Add(challengeTime)
	data, err := json.Marshal(sealed{kind, *s})
	payload := base64.RawURLEncoding.EncodeToString(data)
	return payload + "." + c.sign(payload), err
}

// open relit le cookie value. L'échéance est vérifiée ici : la bibliothèque se
// fierait à l'horloge réelle.
func (c *challenges) open(kind, value string) (webauthn.SessionData, error) {
	payload, signature, _ := strings.Cut(value, ".")
	if !hmac.Equal([]byte(signature), []byte(c.sign(payload))) {
		return webauthn.SessionData{}, errChallenge
	}
	var s sealed
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(data, &s) != nil || s.Kind != kind || !c.now().Before(s.Session.Expires) {
		return webauthn.SessionData{}, errChallenge
	}
	return s.Session, nil
}

// use consomme le défi s, une fois la réponse vérifiée ; la seconde fois, elle
// échoue.
func (c *challenges) use(s webauthn.SessionData) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, expires := range c.used {
		if !now.Before(expires) {
			delete(c.used, k)
		}
	}
	if _, ok := c.used[s.Challenge]; ok {
		return errChallenge
	}
	c.used[s.Challenge] = s.Expires
	return nil
}

// person présente un membre à la bibliothèque WebAuthn.
type person struct {
	store.Member
	handle string
	keys   []store.Passkey
	creds  []webauthn.Credential
}

func (p person) WebAuthnID() []byte                         { return []byte(p.handle) }
func (p person) WebAuthnName() string                       { return p.Name }
func (p person) WebAuthnDisplayName() string                { return p.DisplayName }
func (p person) WebAuthnCredentials() []webauthn.Credential { return p.creds }

// person lit les passkeys du membre m valables sur le portail name.
func (p *Portal) person(ctx context.Context, m store.Member, handle, name string) (person, error) {
	keys, err := p.store.Passkeys(ctx, m.ID, name)
	out := person{Member: m, handle: handle, keys: keys}
	for _, k := range keys {
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(k.Data), &c); err != nil {
			return out, err
		}
		out.creds = append(out.creds, c)
	}
	return out, err
}

// webauthn règle la bibliothèque pour le portail name : lui seul est admis comme
// origine, et l'appareil doit toujours vérifier la personne (empreinte, visage ou
// code).
func (p *Portal) webauthn(r *http.Request) (*webauthn.WebAuthn, string, error) {
	name, err := p.name(r)
	if err != nil {
		return nil, "", err
	}
	w, err := webauthn.New(&webauthn.Config{RPID: name, RPDisplayName: name, RPOrigins: []string{"https://" + name},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(), UserVerification: protocol.VerificationRequired}})
	return w, name, err
}

// passkeyError traduit une erreur ; le détail d'une vérification échouée n'apprend
// rien au visiteur.
func passkeyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errChallenge):
		fail(w, http.StatusUnauthorized, "challenge_expired")
	case errors.Is(err, errPasskeyGone):
		fail(w, http.StatusUnauthorized, "passkey_refused")
	case errors.Is(err, errTooMany):
		fail(w, http.StatusConflict, "too_many_passkeys")
	case errors.Is(err, errLastMeans):
		fail(w, http.StatusConflict, "last_means")
	default:
		internalError(w, err)
	}
}

// challenge envoie options au navigateur, avec le cookie du défi.
func (p *Portal) challenge(w http.ResponseWriter, kind string, options any, s *webauthn.SessionData) {
	value, err := p.challenges.seal(kind, s)
	if err != nil {
		internalError(w, err)
		return
	}
	setCookie(w, PasskeyCookie, value, int(challengeTime.Seconds()))
	writeJSON(w, http.StatusOK, options)
}

// passkeyRequest est le corps des requêtes de passkeys.
type passkeyRequest struct {
	Token      string          // invitation ; vide : membre connecté
	Name       string          // de la passkey créée
	Remember   bool            // « Rester connecté »
	Credential json.RawMessage // réponse de l'appareil
}

// enroll trouve qui crée une passkey, puis appelle next : un membre invité, ou un
// membre connecté qui a le droit de modifier son compte.
func (p *Portal) enroll(next func(w http.ResponseWriter, r *http.Request, in passkeyRequest, m store.Member, v *visit)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in passkeyRequest
		if !sameOrigin(w, r) || !readJSON(w, r, &in) {
			return
		}
		if in.Token != "" {
			if m, ok := p.invited(w, r, in.Token); ok {
				next(w, r, in, m, nil)
			}
			return
		}
		p.withRecent(func(w http.ResponseWriter, r *http.Request, v visit) { next(w, r, in, v.Member, &v) })(w, r)
	}
}

// registerBegin propose à l'appareil de créer une passkey.
func (p *Portal) registerBegin(w http.ResponseWriter, r *http.Request, _ passkeyRequest, m store.Member, _ *visit) {
	wa, name, err := p.webauthn(r)
	if err != nil {
		internalError(w, err)
		return
	}
	handle, err := p.store.MemberHandle(r.Context(), m.ID)
	if err != nil {
		internalError(w, err)
		return
	}
	who, err := p.person(r.Context(), m, handle, name)
	if err != nil {
		internalError(w, err)
		return
	}
	if len(who.keys) >= maxPasskeys {
		passkeyError(w, errTooMany)
		return
	}
	// Un appareil qui en a déjà une ne doit pas en créer une seconde.
	options, session, err := wa.BeginRegistration(who, webauthn.WithExclusions(webauthn.Credentials(who.creds).CredentialDescriptors()))
	if err != nil {
		internalError(w, err)
		return
	}
	p.challenge(w, "register", options, session)
}

// passkeyName nettoie le nom donné à une passkey ; false s'il ne convient pas.
func passkeyName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	bad := strings.ContainsFunc(name, func(c rune) bool { return c < ' ' || c == 0x7f })
	return name, name != "" && len([]rune(name)) <= maxPasskeyName && !bad
}

// registerFinish enregistre la passkey créée par l'appareil.
func (p *Portal) registerFinish(w http.ResponseWriter, r *http.Request, in passkeyRequest, m store.Member, v *visit) {
	label, ok := passkeyName(in.Name)
	if !ok {
		fail(w, http.StatusUnprocessableEntity, "invalid_passkey_name")
		return
	}
	wa, name, err := p.webauthn(r)
	if err != nil {
		internalError(w, err)
		return
	}
	session, err := p.challenges.open("register", cookie(r, PasskeyCookie))
	if err != nil {
		passkeyError(w, err)
		return
	}
	session.Expires = time.Time{} // déjà vérifiée par open
	handle, err := p.store.MemberHandle(r.Context(), m.ID)
	if err != nil {
		internalError(w, err)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(in.Credential))
	if err != nil {
		passkeyError(w, errPasskeyGone)
		return
	}
	// CreateCredential vérifie aussi que le défi était destiné à ce membre.
	credential, err := wa.CreateCredential(person{Member: m, handle: handle}, session, parsed)
	if err != nil {
		passkeyError(w, errPasskeyGone)
		return
	}
	data, err := json.Marshal(credential)
	if err != nil {
		internalError(w, err)
		return
	}
	session.Expires = p.now().Add(challengeTime)
	if err := p.challenges.use(session); err != nil {
		passkeyError(w, err)
		return
	}
	setCookie(w, PasskeyCookie, "", -1)
	add := func(tx *sql.Tx) error {
		n, err := store.CountPasskeys(tx, m.ID, name)
		if err == nil && n >= maxPasskeys {
			err = errTooMany
		}
		if err != nil {
			return err
		}
		return store.AddPasskey(tx, store.Passkey{MemberID: m.ID, CredentialID: base64.RawURLEncoding.EncodeToString(credential.ID),
			RPID: name, Name: label, Data: string(data), CreatedAt: p.now().Unix()})
	}
	if v == nil {
		p.acceptInvite(w, r, m, in.Token, true, add)
		return
	}
	p.change(w, r, *v, "member.passkey_add", add)
}

// loginBegin propose une connexion par passkey, sans demander qui se connecte :
// l'appareil montre les siennes.
func (p *Portal) loginBegin(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(w, r) {
		return
	}
	wa, _, err := p.webauthn(r)
	if err != nil {
		internalError(w, err)
		return
	}
	options, session, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		internalError(w, err)
		return
	}
	p.challenge(w, "login", options, session)
}

// loginFinish connecte le membre dont l'appareil a signé le défi.
func (p *Portal) loginFinish(w http.ResponseWriter, r *http.Request) {
	var in passkeyRequest
	if !sameOrigin(w, r) || !readJSON(w, r, &in) {
		return
	}
	wa, name, err := p.webauthn(r)
	if err != nil {
		internalError(w, err)
		return
	}
	session, err := p.challenges.open("login", cookie(r, PasskeyCookie))
	if err != nil {
		passkeyError(w, err)
		return
	}
	expires := session.Expires
	session.Expires = time.Time{} // déjà vérifiée par open
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(in.Credential))
	if err != nil {
		passkeyError(w, errPasskeyGone)
		return
	}
	var who person
	var broken error // base illisible : à distinguer d'un refus
	find := func(_, handle []byte) (webauthn.User, error) {
		m, err := p.store.MemberByHandle(r.Context(), string(handle))
		if err == nil {
			who, err = p.person(r.Context(), m, string(handle), name)
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			broken = err
		}
		return who, err
	}
	_, credential, err := wa.ValidatePasskeyLogin(find, session, parsed)
	if broken != nil {
		internalError(w, broken)
		return
	}
	if err != nil || !who.Enabled {
		passkeyError(w, errPasskeyGone)
		return
	}
	session.Expires = expires
	if err := p.challenges.use(session); err != nil {
		passkeyError(w, err)
		return
	}
	setCookie(w, PasskeyCookie, "", -1)
	if who.Source == store.MemberLDAP {
		// Une passkey ne dit pas si la personne fait encore partie de l'annuaire.
		if p.directory == nil {
			passkeyError(w, errPasskeyGone)
			return
		}
		switch m, err := p.reread(r.Context(), who.Member); {
		case errors.Is(err, directory.ErrUnavailable):
			fail(w, http.StatusUnauthorized, "directory_unavailable")
			return
		case errors.Is(err, store.ErrNotFound):
			passkeyError(w, errPasskeyGone)
			return
		case err != nil:
			internalError(w, err)
			return
		default:
			who.Member = m
		}
	}
	p.passkeySession(w, r, who, credential, in.Remember)
}

// passkeySession ouvre la session de who, qui vient d'utiliser credential.
func (p *Portal) passkeySession(w http.ResponseWriter, r *http.Request, who person, credential *webauthn.Credential, remember bool) {
	// Un compteur qui recule peut trahir une copie de la clé. Les passkeys
	// synchronisées n'en ont pas, ou un peu fiable : c'est signalé, pas bloqué.
	backwards := credential.Authenticator.CloneWarning
	credential.Authenticator.CloneWarning = false
	data, err := json.Marshal(credential)
	if err != nil {
		internalError(w, err)
		return
	}
	id := base64.RawURLEncoding.EncodeToString(credential.ID)
	err = p.openSession(w, r, who.Member, true, remember, func(tx *sql.Tx) error {
		// Relu ici : le membre ou sa passkey ont pu être retirés entre-temps.
		if err := store.UsePasskey(tx, who.ID, id, string(data), p.now()); err != nil {
			return err
		}
		if backwards {
			return store.AddAudit(tx, p.now(), who.Name, "member.passkey_counter", who.Name, "")
		}
		return nil
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		passkeyError(w, errPasskeyGone)
	case err != nil:
		internalError(w, err)
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// renamePasskey change le nom d'une passkey du membre.
func (p *Portal) renamePasskey(w http.ResponseWriter, r *http.Request, v visit) {
	var in struct{ Name string }
	if !readJSON(w, r, &in) {
		return
	}
	name, ok := passkeyName(in.Name)
	if !ok {
		fail(w, http.StatusUnprocessableEntity, "invalid_passkey_name")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	p.change(w, r, v, "member.passkey_rename", func(tx *sql.Tx) error { return store.RenamePasskey(tx, v.MemberID, id, name) })
}

// deletePasskey retire une passkey du membre et ferme ses autres sessions. La
// dernière ne se retire pas sans autre moyen de se connecter.
func (p *Portal) deletePasskey(w http.ResponseWriter, r *http.Request, v visit) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	p.change(w, r, v, "member.passkey_delete", func(tx *sql.Tx) error {
		if err := store.DeletePasskey(tx, v.MemberID, id, v.ID); err != nil {
			return err
		}
		m, err := store.MemberIn(r.Context(), tx, v.MemberID)
		if err == nil && m.Source == store.MemberLocal && !m.HasPassword && m.Passkeys == 0 {
			err = errLastMeans
		}
		return err
	})
}
