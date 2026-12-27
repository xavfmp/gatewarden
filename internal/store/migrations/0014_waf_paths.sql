-- Chemins d'un site qui ne passent pas par le pare-feu applicatif, en JSON.
ALTER TABLE hosts ADD COLUMN waf_paths TEXT NOT NULL DEFAULT '[]';
