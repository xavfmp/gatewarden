-- Schéma initial : hôtes proxy, comptes d'administration, sessions, audit.

CREATE TABLE hosts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    scheme             TEXT    NOT NULL,            -- http ou https, vers la cible
    target_host        TEXT    NOT NULL,
    target_port        INTEGER NOT NULL,
    tls                TEXT    NOT NULL,            -- none, acme ou internal
    force_https        INTEGER NOT NULL,
    hsts               INTEGER NOT NULL,
    http3              INTEGER NOT NULL,
    skip_target_verify INTEGER NOT NULL,
    enabled            INTEGER NOT NULL,
    version            INTEGER NOT NULL DEFAULT 1   -- détecte les modifications concurrentes
);

-- Un nom n'appartient qu'à un seul hôte.
CREATE TABLE host_domains (
    domain   TEXT    PRIMARY KEY,
    host_id  INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    position INTEGER NOT NULL
);

CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
);

CREATE TABLE sessions (
    token_hash TEXT    PRIMARY KEY,                 -- SHA-256 du jeton du cookie
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf       TEXT    NOT NULL,
    expires_at INTEGER NOT NULL                     -- secondes Unix
);

CREATE TABLE audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         INTEGER NOT NULL,                    -- secondes Unix
    user_email TEXT    NOT NULL,
    action     TEXT    NOT NULL,
    object     TEXT    NOT NULL,
    detail     TEXT    NOT NULL
);
