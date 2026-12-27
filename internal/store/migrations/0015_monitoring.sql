-- Supervision en lecture seule (/metrics et /api/v1/status), sur une seule ligne. Fermée
-- tant que l'administrateur n'a pas créé de jeton.
CREATE TABLE monitoring (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    token_hash TEXT    NOT NULL DEFAULT '',  -- vide : fermée ; le jeton lui-même n'est pas gardé
    created    INTEGER NOT NULL DEFAULT 0    -- secondes Unix
);
INSERT INTO monitoring (id) VALUES (1);
