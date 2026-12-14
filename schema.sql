CREATE TABLE IF NOT EXISTS commenti (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  meta_id TEXT NOT NULL,
  nome TEXT NOT NULL,
  email TEXT NOT NULL,
  testo TEXT NOT NULL,
  foto_key TEXT,
  stato TEXT NOT NULL DEFAULT 'in_attesa',  -- in_attesa | approvato | rifiutato
  creato_il TEXT NOT NULL DEFAULT (datetime('now')),
  ip_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_commenti_meta_stato ON commenti (meta_id, stato);
CREATE INDEX IF NOT EXISTS idx_commenti_ip ON commenti (ip_hash, creato_il);
