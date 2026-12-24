-- Certificats importés. La clé privée est en clair, comme les identifiants DNS :
-- elle ne doit jamais sortir par l'API ni par le journal.
CREATE TABLE certificates (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT NOT NULL UNIQUE,
    cert_pem TEXT NOT NULL,              -- certificat du site puis ses intermédiaires
    key_pem  TEXT NOT NULL
);

-- NULL : pas de certificat importé.
ALTER TABLE hosts ADD COLUMN certificate_id INTEGER REFERENCES certificates(id);
