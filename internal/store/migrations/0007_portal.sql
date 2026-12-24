-- Portail d'authentification : membres, passkeys, invitations, sessions et règle
-- d'accès de chaque hôte. Les hôtes existants restent publics. Ajout de colonnes
-- seulement sur hosts, comme en 0002.
ALTER TABLE hosts ADD COLUMN access TEXT NOT NULL DEFAULT 'public';       -- public, members ou selected
ALTER TABLE hosts ADD COLUMN access_groups TEXT NOT NULL DEFAULT '[]';    -- noms, en JSON
ALTER TABLE hosts ADD COLUMN access_members TEXT NOT NULL DEFAULT '[]';   -- identifiants, en JSON
ALTER TABLE hosts ADD COLUMN access_passkey INTEGER NOT NULL DEFAULT 0;   -- session par passkey exigée
ALTER TABLE hosts ADD COLUMN access_paths TEXT NOT NULL DEFAULT '[]';     -- chemins sans connexion, en JSON

-- Les membres se connectent aux sites, jamais à l'administration (users).
-- AUTOINCREMENT : un identifiant ne resert pas, une règle ne change donc pas de
-- bénéficiaire.
CREATE TABLE members (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL UNIQUE,          -- en minuscules
    display_name  TEXT    NOT NULL,
    email         TEXT    NOT NULL,
    groups        TEXT    NOT NULL,                 -- noms, en JSON
    source        TEXT    NOT NULL,                 -- local ou ldap
    external_id   TEXT    NOT NULL DEFAULT '',      -- identifiant stable dans l'annuaire
    password_hash TEXT    NOT NULL DEFAULT '',      -- vide : pas de mot de passe ici
    handle        TEXT    NOT NULL UNIQUE,          -- identifiant aléatoire donné aux passkeys
    enabled       INTEGER NOT NULL,
    last_login    INTEGER NOT NULL DEFAULT 0,       -- secondes Unix
    checked_at    INTEGER NOT NULL DEFAULT 0,       -- dernière relecture dans l'annuaire
    version       INTEGER NOT NULL DEFAULT 1        -- détecte les modifications concurrentes
);

CREATE TABLE member_passkeys (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    member_id     INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    credential_id TEXT    NOT NULL UNIQUE,          -- en base64url
    rp_id         TEXT    NOT NULL,                 -- nom du portail : elle ne vaut que pour lui
    name          TEXT    NOT NULL,                 -- choisi par le membre
    data          TEXT    NOT NULL,                 -- clé publique et état, en JSON
    created_at    INTEGER NOT NULL,
    last_used     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX member_passkeys_member ON member_passkeys(member_id);

-- Un seul lien d'invitation valable par membre.
CREATE TABLE member_invites (
    member_id  INTEGER PRIMARY KEY REFERENCES members(id) ON DELETE CASCADE,
    token_hash TEXT    NOT NULL UNIQUE,             -- SHA-256
    expires_at INTEGER NOT NULL
);

-- Sessions du portail.
CREATE TABLE member_sessions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT    NOT NULL UNIQUE,             -- SHA-256 du cookie du portail
    member_id  INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    passkey    INTEGER NOT NULL,                    -- ouverte avec une passkey
    created_at INTEGER NOT NULL,                    -- secondes Unix
    last_seen  INTEGER NOT NULL,
    idle       INTEGER NOT NULL,                    -- secondes sans visite permises ; 0 : pas de limite
    expires_at INTEGER NOT NULL,
    agent      TEXT    NOT NULL                     -- navigateur, pour la reconnaître
);
CREATE INDEX member_sessions_member ON member_sessions(member_id);

-- Un cookie par site ouvert : il ne vaut que là, et tombe avec la session.
CREATE TABLE member_sites (
    token_hash TEXT    PRIMARY KEY,                 -- SHA-256 du cookie du site
    session_id INTEGER NOT NULL REFERENCES member_sessions(id) ON DELETE CASCADE,
    host_id    INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE
);
CREATE INDEX member_sites_session ON member_sites(session_id);
CREATE INDEX member_sites_host ON member_sites(host_id);

-- Réglages du portail, sur une seule ligne. Durées en secondes.
CREATE TABLE portal_settings (
    id       INTEGER PRIMARY KEY CHECK (id = 1),
    idle     INTEGER NOT NULL,                      -- fermeture sans visite
    lifetime INTEGER NOT NULL,                      -- durée maximale
    remember INTEGER NOT NULL,                      -- durée avec « Rester connecté »
    version  INTEGER NOT NULL DEFAULT 1
);
INSERT INTO portal_settings (id, idle, lifetime, remember) VALUES (1, 86400, 604800, 2592000);

-- Annuaire LDAP, facultatif, sur une seule ligne (voir store.Directory).
CREATE TABLE ldap_settings (
    id       INTEGER PRIMARY KEY CHECK (id = 1),
    config   TEXT    NOT NULL,                      -- réglages, en JSON, sans le mot de passe
    password TEXT    NOT NULL DEFAULT '',           -- du compte de lecture
    version  INTEGER NOT NULL DEFAULT 1
);
INSERT INTO ldap_settings (id, config) VALUES (1, '{}');
