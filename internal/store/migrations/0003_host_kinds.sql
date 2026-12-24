-- Variantes d'hôte : proxy, redirect (redirection) ou notfound (404). Les hôtes
-- existants sont des proxys. Ajout de colonnes seulement, comme en 0002.
ALTER TABLE hosts ADD COLUMN kind TEXT NOT NULL DEFAULT 'proxy';
ALTER TABLE hosts ADD COLUMN redirect_url TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN redirect_code INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN keep_path INTEGER NOT NULL DEFAULT 0;
