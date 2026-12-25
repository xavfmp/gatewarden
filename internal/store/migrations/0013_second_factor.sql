-- Double authentification des administrateurs. Personne ne l'a au départ, et rien ne
-- l'exige.
CREATE TABLE second_factor (
    user_id   INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret    TEXT    NOT NULL,                     -- clé des codes, en base32 ; ne ressort jamais de l'API
    last_step INTEGER NOT NULL                      -- période du dernier code accepté : un code ne sert qu'une fois
);

-- Codes de secours encore valables ; un code employé est supprimé.
CREATE TABLE recovery_codes (
    user_id   INTEGER NOT NULL REFERENCES second_factor(user_id) ON DELETE CASCADE,
    code_hash TEXT    NOT NULL,                     -- SHA-256
    PRIMARY KEY (user_id, code_hash)
);

-- Réglages communs à tous les administrateurs, sur une seule ligne.
CREATE TABLE admin_settings (
    id                    INTEGER PRIMARY KEY CHECK (id = 1),
    require_second_factor INTEGER NOT NULL DEFAULT 0
);
INSERT INTO admin_settings (id) VALUES (1);
