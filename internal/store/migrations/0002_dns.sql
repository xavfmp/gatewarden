-- Comptes chez les fournisseurs DNS, pour les certificats par DNS-01.
CREATE TABLE dns_accounts (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,              -- nom du module Caddy
    settings TEXT NOT NULL               -- objet JSON, secrets compris
);

-- NULL : pas de DNS-01. Ajout de colonne seulement : reconstruire hosts
-- effacerait les domaines en cascade.
ALTER TABLE hosts ADD COLUMN dns_account_id INTEGER REFERENCES dns_accounts(id);
