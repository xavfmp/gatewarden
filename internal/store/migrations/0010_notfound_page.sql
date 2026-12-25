-- Page montrée par un domaine en 404. Vides : textes de la page de base ; page_html la
-- remplace en entier.
ALTER TABLE hosts ADD COLUMN page_title TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN page_message TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN page_html TEXT NOT NULL DEFAULT '';
