-- Personal booking links per member, and forwarding for links that were renamed.
ALTER TABLE workspace_members ADD COLUMN handle TEXT;
CREATE UNIQUE INDEX idx_wm_handle ON workspace_members(handle) WHERE handle IS NOT NULL;
CREATE TABLE handle_redirects (
  old_handle TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL,
  member_id INTEGER,
  created_at INTEGER NOT NULL
);
