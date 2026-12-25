-- Sauvegardes automatiques : réglages, sur une seule ligne. Aucune destination n'est
-- activée au départ.
CREATE TABLE auto_backup (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    config       TEXT    NOT NULL,                 -- JSON, sans aucun secret
    secrets      TEXT    NOT NULL DEFAULT '{}',    -- JSON, ne ressort jamais de l'API
    installation TEXT    NOT NULL,                 -- dans le nom des copies ; change à chaque restauration
    version      INTEGER NOT NULL DEFAULT 1        -- détecte les modifications concurrentes
);
INSERT INTO auto_backup (id, config, installation)
VALUES (1, '{"hour":3,"keep":{"days":7,"weeks":4,"months":6}}', lower(hex(randomblob(4))));

-- Où en est chaque destination activée.
CREATE TABLE backup_state (
    destination TEXT    PRIMARY KEY,
    token       INTEGER NOT NULL DEFAULT (random()), -- change avec l'adresse : le résultat d'un envoi vers l'ancienne est ignoré
    since       INTEGER NOT NULL,                  -- activée, ou changée d'adresse ; secondes Unix
    ok_at       INTEGER NOT NULL DEFAULT 0,        -- dernière réussite ; 0 : aucune
    ok_name     TEXT    NOT NULL DEFAULT '',
    ok_size     INTEGER NOT NULL DEFAULT 0,
    tried_at    INTEGER NOT NULL DEFAULT 0,        -- dernier essai
    code        TEXT    NOT NULL DEFAULT '',       -- cause de son échec ; vide : réussi
    warning     TEXT    NOT NULL DEFAULT ''        -- copie faite, mais anciennes non triées
);
