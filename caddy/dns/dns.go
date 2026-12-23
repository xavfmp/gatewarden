// Package dns branche dans Caddy quatre fournisseurs DNS dont les modules
// « caddy-dns » sont publiés sans licence, et ne peuvent donc pas être
// redistribués. Les bibliothèques libdns qui font le travail sont sous licence
// MIT ; il ne reste qu'à les déclarer auprès de Caddy.
//
// Les noms JSON des réglages sont ceux des bibliothèques. Les valeurs sont
// prises telles quelles : aucune variable « {…} » n'est interprétée.
package dns

import (
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/certmagic"
	"github.com/libdns/digitalocean"
	"github.com/libdns/duckdns"
	"github.com/libdns/namecheap"
	"github.com/libdns/vultr/v2"
)

func init() {
	caddy.RegisterModule(&DigitalOcean{})
	caddy.RegisterModule(&DuckDNS{})
	caddy.RegisterModule(&Namecheap{})
	caddy.RegisterModule(&Vultr{})
}

// Chaque module sait publier et retirer l'enregistrement du défi DNS-01.
var (
	_ certmagic.DNSProvider = (*DigitalOcean)(nil)
	_ certmagic.DNSProvider = (*DuckDNS)(nil)
	_ certmagic.DNSProvider = (*Namecheap)(nil)
	_ certmagic.DNSProvider = (*Vultr)(nil)
)

// DigitalOcean est le module dns.providers.digitalocean.
type DigitalOcean struct{ digitalocean.Provider }

// CaddyModule déclare le module à Caddy.
func (*DigitalOcean) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "dns.providers.digitalocean", New: func() caddy.Module { return new(DigitalOcean) }}
}

// DuckDNS est le module dns.providers.duckdns.
type DuckDNS struct{ duckdns.Provider }

// CaddyModule déclare le module à Caddy.
func (*DuckDNS) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "dns.providers.duckdns", New: func() caddy.Module { return new(DuckDNS) }}
}

// Namecheap est le module dns.providers.namecheap.
type Namecheap struct{ namecheap.Provider }

// CaddyModule déclare le module à Caddy.
func (*Namecheap) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "dns.providers.namecheap", New: func() caddy.Module { return new(Namecheap) }}
}

// Vultr est le module dns.providers.vultr.
type Vultr struct{ vultr.Provider }

// CaddyModule déclare le module à Caddy.
func (*Vultr) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "dns.providers.vultr", New: func() caddy.Module { return new(Vultr) }}
}
