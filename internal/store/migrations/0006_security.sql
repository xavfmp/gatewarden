-- Réglages de sécurité d'un hôte. Rien n'est activé sur les hôtes existants. Ajout
-- de colonnes seulement, comme en 0002.
ALTER TABLE hosts ADD COLUMN waf TEXT NOT NULL DEFAULT 'off';            -- off, observe ou block
ALTER TABLE hosts ADD COLUMN waf_body_mib INTEGER NOT NULL DEFAULT 1;    -- corps hors fichiers
ALTER TABLE hosts ADD COLUMN waf_file_mib INTEGER NOT NULL DEFAULT 100;  -- requête entière
ALTER TABLE hosts ADD COLUMN waf_methods INTEGER NOT NULL DEFAULT 0;     -- PUT, PATCH et DELETE
ALTER TABLE hosts ADD COLUMN waf_binary INTEGER NOT NULL DEFAULT 0;      -- application/octet-stream
ALTER TABLE hosts ADD COLUMN waf_exclusions TEXT NOT NULL DEFAULT '[]';  -- numéros de règles, en JSON
ALTER TABLE hosts ADD COLUMN crowdsec INTEGER NOT NULL DEFAULT 0;
