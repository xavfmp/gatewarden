-- Pourquoi Caddy a répondu à la place du site : un code, jamais le message, qui peut
-- citer la requête (voir cause.go).
ALTER TABLE requests ADD COLUMN cause TEXT NOT NULL DEFAULT '';
