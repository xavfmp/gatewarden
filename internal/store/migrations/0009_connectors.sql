-- Connecteurs : conteneurs distants qui appellent Gatewarden en WireGuard.
CREATE TABLE connectors (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL UNIQUE,
    address    TEXT    NOT NULL UNIQUE,            -- dans le tunnel
    public_key TEXT    NOT NULL,                   -- la clé privée n'est jamais gardée
    shared_key TEXT    NOT NULL,
    enabled    INTEGER NOT NULL,
    version    INTEGER NOT NULL DEFAULT 1          -- détecte les modifications concurrentes
);

-- Le bout de Gatewarden, sur une seule ligne.
CREATE TABLE connector_settings (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    private_key TEXT    NOT NULL DEFAULT '',       -- créée avec le premier connecteur
    endpoint    TEXT    NOT NULL DEFAULT '',       -- adresse publique annoncée, hôte:port
    version     INTEGER NOT NULL DEFAULT 1
);
INSERT INTO connector_settings (id) VALUES (1);

-- Connecteur par lequel joindre la cible ; vide : le réseau de Gatewarden.
ALTER TABLE hosts   ADD COLUMN connector_id INTEGER REFERENCES connectors(id);
ALTER TABLE streams ADD COLUMN connector_id INTEGER REFERENCES connectors(id);
