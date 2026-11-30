CREATE TABLE IF NOT EXISTS anon_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  invite_code TEXT NOT NULL UNIQUE,
  organizer_hash TEXT NOT NULL,
  drawn INTEGER NOT NULL DEFAULT 0 CHECK (drawn IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS anon_participants (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL REFERENCES anon_groups(id) ON DELETE CASCADE,
  name TEXT NOT NULL COLLATE NOCASE,
  code_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(group_id,name),
  UNIQUE(group_id,code_hash)
);
CREATE TABLE IF NOT EXISTS anon_assignments (
  group_id TEXT NOT NULL REFERENCES anon_groups(id) ON DELETE CASCADE,
  giver_id TEXT NOT NULL REFERENCES anon_participants(id) ON DELETE CASCADE,
  receiver_id TEXT NOT NULL REFERENCES anon_participants(id) ON DELETE CASCADE,
  PRIMARY KEY(group_id,giver_id),
  UNIQUE(group_id,receiver_id),
  CHECK(giver_id <> receiver_id)
);