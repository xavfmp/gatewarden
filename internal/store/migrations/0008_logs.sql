-- Journal des requêtes. Tous les hôtes, existants compris, sont journalisés : le
-- jour où l'on cherche une erreur, elle doit être là. Les requêtes elles-mêmes sont
-- dans une autre base, logs.db (voir internal/logs).
ALTER TABLE hosts ADD COLUMN log TEXT NOT NULL DEFAULT 'full'; -- full, stats ou off

-- Durée et place accordées aux requêtes, sur une seule ligne.
CREATE TABLE log_settings (
    id       INTEGER PRIMARY KEY CHECK (id = 1),
    days     INTEGER NOT NULL,           -- jours gardés
    size_mib INTEGER NOT NULL,           -- place occupée, au plus
    mask_ip  INTEGER NOT NULL DEFAULT 0, -- efface la fin des adresses des visiteurs
    version  INTEGER NOT NULL DEFAULT 1
);
INSERT INTO log_settings (id, days, size_mib) VALUES (1, 30, 500);
