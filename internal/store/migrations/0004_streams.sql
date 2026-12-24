-- Streams : un port TCP ou UDP relayé vers une cible.
CREATE TABLE streams (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    protocol    TEXT    NOT NULL,                   -- tcp ou udp
    listen_port INTEGER NOT NULL,
    target_host TEXT    NOT NULL,
    target_port INTEGER NOT NULL,
    enabled     INTEGER NOT NULL,
    version     INTEGER NOT NULL DEFAULT 1,         -- détecte les modifications concurrentes
    UNIQUE (protocol, listen_port)                  -- Caddy accepterait un doublon sans erreur
);
