-- Requêtes reçues par les sites, et statistiques par heure. Base à part, absente des
-- sauvegardes : elle peut être effacée sans rien casser.

-- Un seul index, la date : chaque autre index coûterait plus à l'écriture qu'il ne
-- ferait gagner à la recherche (voir le plan de la phase 4).
CREATE TABLE requests (
    id       INTEGER PRIMARY KEY AUTOINCREMENT, -- jamais réutilisé : il sert à paginer
    at       INTEGER NOT NULL,                  -- fin de la requête, millisecondes Unix
    site     TEXT    NOT NULL,                  -- premier domaine ; vide : nom inconnu
    host     TEXT    NOT NULL,
    ip       TEXT    NOT NULL,
    method   TEXT    NOT NULL,
    path     TEXT    NOT NULL,                  -- sans les valeurs des paramètres
    query    TEXT    NOT NULL,                  -- noms des paramètres
    status   INTEGER NOT NULL,                  -- 0 : visiteur parti avant la réponse
    duration INTEGER NOT NULL,                  -- millisecondes
    received INTEGER NOT NULL,                  -- octets
    sent     INTEGER NOT NULL,                  -- octets
    proto    TEXT    NOT NULL,
    agent    TEXT    NOT NULL,
    referer  TEXT    NOT NULL,
    member   TEXT    NOT NULL,
    ref      TEXT    NOT NULL,                  -- référence du WAF
    refused  TEXT    NOT NULL                   -- crowdsec, access, waf ou vide
);
CREATE INDEX requests_at ON requests (at);

-- Règles du pare-feu qui ont reconnu une requête, par référence.
CREATE TABLE waf_events (
    ref     TEXT    PRIMARY KEY,
    at      INTEGER NOT NULL,                   -- millisecondes Unix
    blocked INTEGER NOT NULL,
    rules   TEXT    NOT NULL                    -- en JSON, voir waf.Rule
) WITHOUT ROWID;

-- Une ligne par heure et par site. Le nombre de requêtes est la somme des colonnes
-- « status ». Aucune donnée sur les visiteurs.
CREATE TABLE hourly (
    hour             INTEGER NOT NULL,          -- début de l'heure, secondes Unix
    site             TEXT    NOT NULL,          -- vide : noms inconnus
    status_none      INTEGER NOT NULL,          -- visiteur parti avant la réponse
    status_1xx       INTEGER NOT NULL,          -- connexions WebSocket
    status_2xx       INTEGER NOT NULL,
    status_3xx       INTEGER NOT NULL,
    status_4xx       INTEGER NOT NULL,
    status_5xx       INTEGER NOT NULL,
    refused_crowdsec INTEGER NOT NULL,
    refused_access   INTEGER NOT NULL,
    refused_waf      INTEGER NOT NULL,
    received         INTEGER NOT NULL,          -- octets
    sent             INTEGER NOT NULL,          -- octets
    -- Durées, WebSocket exclus : jusqu'à 50 ms, 200 ms, 1 s, 5 s, 30 s, et au-delà.
    under_50ms       INTEGER NOT NULL,
    under_200ms      INTEGER NOT NULL,
    under_1s         INTEGER NOT NULL,
    under_5s         INTEGER NOT NULL,
    under_30s        INTEGER NOT NULL,
    longer           INTEGER NOT NULL,
    lost             INTEGER NOT NULL,          -- comptées ici, mais dont le détail manque
    PRIMARY KEY (hour, site)
) WITHOUT ROWID;
