package host

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

var (
	// label est un élément de nom de domaine, en ASCII (punycode compris).
	label = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`
	// domainRE accepte un nom complet, éventuellement précédé de « *. ».
	domainRE = regexp.MustCompile(`^(\*\.)?(` + label + `\.)*` + label + `$`)
	// targetRE accepte un nom de machine ou de conteneur (tiret bas admis). Il
	// exclut notamment { et }, que Caddy interpréterait comme une variable.
	targetRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?$`)
)

// Normalize met la saisie sous sa forme canonique : espaces retirés, domaines en
// minuscules, sans point final, les noms internationaux en punycode.
func (h *Host) Normalize() {
	for i, d := range h.Domains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		rest, wildcard := strings.CutPrefix(d, "*.")
		if ascii, err := idna.Lookup.ToASCII(rest); err == nil {
			rest = ascii
		}
		if wildcard {
			rest = "*." + rest
		}
		h.Domains[i] = rest
	}
	h.TargetHost = strings.TrimSpace(h.TargetHost)
	h.RedirectURL = normalizeURL(h.RedirectURL)
	if h.TLS != TLSCustom {
		h.CertificateID = nil
	}
	if h.Kind == "" {
		h.Kind = KindProxy
	}
	// Les adresses du portail portent des jetons de connexion : jamais leurs valeurs.
	if h.Log == "" || h.Log == LogValues && h.Kind == KindPortal {
		h.Log = LogFull
	}
	// Une variante n'enregistre pas les champs des autres.
	if h.Kind != KindProxy {
		h.Scheme, h.TargetHost, h.TargetPort, h.SkipTargetVerify = "", "", 0, false
		h.ConnectorID = nil
		crowdsec := h.CrowdSec && h.Kind == KindPortal // public, il est le plus exposé
		h.Security, h.Protection = DefaultSecurity(), DefaultProtection()
		h.CrowdSec = crowdsec
	}
	h.Security.normalize()
	h.Protection.normalize()
	if h.Kind != KindRedirect {
		h.RedirectURL, h.RedirectCode, h.KeepPath = "", 0, false
	}
	if h.Kind != KindNotFound {
		h.Page = Page{}
	}
	h.Page.normalize()
}

// Validate renvoie les saisies refusées, au plus une par champ. L'hôte doit
// avoir été normalisé.
func (h Host) Validate() []FieldError {
	var errs []FieldError
	add := func(field, code string) { errs = append(errs, FieldError{field, code}) }

	if code := h.domainsError(); code != "" {
		add("domains", code)
	}
	switch h.Kind {
	case KindProxy:
		if h.Scheme != "http" && h.Scheme != "https" {
			add("scheme", "invalid")
		}
		if !ValidTarget(h.TargetHost) {
			add("targetHost", "invalid_target")
		}
		if h.TargetPort < 1 || h.TargetPort > 65535 {
			add("targetPort", "invalid_port")
		}
		h.Security.validate(add)
		h.validateAccess(add)
	case KindRedirect:
		if code := h.redirectError(); code != "" {
			add("redirectUrl", code)
		}
		if !slices.Contains(redirectCodes, h.RedirectCode) {
			add("redirectCode", "invalid")
		}
	case KindNotFound:
		h.Page.validate(add)
	case KindPortal:
		h.validatePortal(add)
	default:
		add("kind", "invalid")
	}
	if !h.Log.valid() {
		add("log", "invalid")
	}
	if (h.Protected() || h.Kind == KindPortal) && h.TLS != TLSNone && !h.ForceHTTPS {
		add("forceHttps", "access_needs_https")
	}
	if h.DNSAccountID != nil && h.TLS != TLSACME {
		add("dnsAccountId", "dns_needs_acme")
	}
	switch h.TLS {
	case TLSACME, TLSInternal:
	case TLSCustom:
		if h.CertificateID == nil {
			add("certificateId", "certificate_required")
		}
	case TLSNone:
		for _, o := range []struct {
			field string
			set   bool
		}{{"forceHttps", h.ForceHTTPS}, {"hsts", h.HSTS}, {"http3", h.HTTP3}} {
			if o.set {
				add(o.field, "needs_tls")
			}
		}
	default:
		add("tls", "invalid")
	}
	return errs
}

// ValidTarget dit si s est une adresse IP ou un nom de machine ou de conteneur.
func ValidTarget(s string) bool {
	// Une adresse IPv6 peut porter une zone (%eth0), qui n'a pas de sens ici.
	_, err := netip.ParseAddr(s)
	return (err == nil || targetRE.MatchString(s)) && !strings.ContainsAny(s, "%{}")
}

// domainsError renvoie le code du premier problème des domaines, ou "".
func (h Host) domainsError() string {
	if len(h.Domains) == 0 {
		return "required"
	}
	for i, d := range h.Domains {
		if len(d) > 253 || !domainRE.MatchString(d) {
			return "invalid_domain"
		}
		if slices.Contains(h.Domains[:i], d) {
			return "duplicate_domain"
		}
		// Un certificat public pour *.x exige DNS-01.
		if h.TLS == TLSACME && h.DNSAccountID == nil && strings.HasPrefix(d, "*.") {
			return "wildcard_needs_dns"
		}
	}
	return ""
}
