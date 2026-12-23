package dnsprovider

import "encoding/json"

// googleTokenURI est la seule adresse où envoyer une demande de jeton Google.
const googleTokenURI = "https://oauth2.googleapis.com/token"

// ServiceAccountKey vérifie le contenu d'une clé Google et le réécrit avec les
// seuls champs d'un compte de service.
//
// La bibliothèque Google accepte d'autres types de « clés » (compte externe…)
// qui lui font lire un fichier ou appeler une adresse au choix de l'auteur : une
// saisie libre permettrait d'envoyer la base de Gatewarden à un tiers. Tout autre
// type est donc refusé, et l'adresse des jetons est imposée.
func ServiceAccountKey(content string) (string, bool) {
	var in map[string]any
	if json.Unmarshal([]byte(content), &in) != nil || in["type"] != "service_account" {
		return "", false
	}
	out := map[string]string{"type": "service_account", "token_uri": googleTokenURI}
	for _, key := range []string{"client_email", "private_key", "private_key_id", "client_id", "project_id"} {
		if v, ok := in[key].(string); ok && v != "" {
			out[key] = v
		}
	}
	if out["client_email"] == "" || out["private_key"] == "" {
		return "", false
	}
	data, err := json.Marshal(out)
	return string(data), err == nil
}

// validFile dit si le contenu saisi pour un réglage fichier est acceptable. Le
// seul réglage de ce genre est la clé d'un compte de service Google.
func validFile(content string) bool {
	_, ok := ServiceAccountKey(content)
	return ok
}
