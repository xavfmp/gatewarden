-- Alertes : réglages, sur une seule ligne. Tout est éteint tant que l'administrateur
-- n'a rien réglé.
CREATE TABLE alert_settings (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    config  TEXT    NOT NULL,                      -- JSON, sans aucun secret
    secrets TEXT    NOT NULL DEFAULT '{}',         -- JSON, ne ressort jamais de l'API
    version INTEGER NOT NULL DEFAULT 1             -- détecte les modifications concurrentes
);
INSERT INTO alert_settings (id, config) VALUES (1, '{"wafThreshold":100}');

-- Problèmes en cours et passés.
CREATE TABLE alerts (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    kind     TEXT    NOT NULL,
    subject  TEXT    NOT NULL,                     -- site ou connecteur ; vide : Gatewarden
    count    INTEGER NOT NULL,
    detail   TEXT    NOT NULL,                     -- code traduit par l'interface
    unstable INTEGER NOT NULL,
    since    INTEGER NOT NULL,                     -- secondes Unix
    told     INTEGER NOT NULL DEFAULT 0,           -- 0 : aucun message n'est encore parti
    ended    INTEGER NOT NULL DEFAULT 0            -- 0 : en cours
);
CREATE INDEX alerts_ended ON alerts (ended);
