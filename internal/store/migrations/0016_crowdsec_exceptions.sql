-- Chemins d'un site dont CrowdSec ne voit pas les requêtes, en JSON.
ALTER TABLE hosts ADD COLUMN crowdsec_paths TEXT NOT NULL DEFAULT '[]';
-- Adresses et plages que CrowdSec ne refuse jamais, sur aucun site.
CREATE TABLE crowdsec_allowed (
    id      INTEGER PRIMARY KEY,
    address TEXT NOT NULL UNIQUE,     -- forme normale : 192.0.2.7, 192.0.2.0/24, 2001:db8::/48
    note    TEXT NOT NULL DEFAULT ''  -- commentaire libre
);
