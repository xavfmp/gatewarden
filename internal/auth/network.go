package auth

import "net/netip"

// NetworkKey renvoie ce qui identifie un visiteur pour compter ses essais : son adresse,
// ou son réseau /64 en IPv6, où changer d'adresse ne coûte rien. Un texte qui n'est pas une
// adresse est rendu tel quel.
func NetworkKey(address string) string {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	if a = a.Unmap(); a.Is6() {
		if prefix, err := a.WithZone("").Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return a.String()
}
