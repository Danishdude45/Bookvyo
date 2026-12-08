CREATE TABLE accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  handle TEXT NOT NULL UNIQUE,
  plan TEXT NOT NULL DEFAULT 'owner',
  resend_key_enc TEXT,
  from_email TEXT,
  reply_to TEXT,
  created_at INTEGER NOT NULL,
  require_code INTEGER NOT NULL DEFAULT 1,
  theme TEXT NOT NULL DEFAULT 'dark',
  logo_v INTEGER
);

CREATE TABLE members (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  pass_hash TEXT,
  time_zone TEXT NOT NULL DEFAULT 'America/New_York',
  role TEXT NOT NULL DEFAULT 'owner',
  weight INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  photo_v INTEGER
);

CREATE TABLE workspace_members (
  account_id INTEGER NOT NULL,
  member_id INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner',
  created_at INTEGER,
  PRIMARY KEY (account_id, member_id)
);

CREATE TABLE invites (
  token TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL,
  email TEXT NOT NULL,
  name TEXT,
  invited_by INTEGER,
  created_at INTEGER NOT NULL,
  accepted_at INTEGER
);

CREATE TABLE sessions (
  token TEXT PRIMARY KEY,
  member_id INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  account_id INTEGER
);

CREATE TABLE calendars (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL,
  member_id INTEGER NOT NULL,
  provider TEXT NOT NULL,
  account_email TEXT,
  tokens_enc TEXT NOT NULL,
  check_busy INTEGER NOT NULL DEFAULT 1,
  write_to INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ok',
  created_at INTEGER NOT NULL
);

CREATE TABLE availability (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL,
  member_id INTEGER NOT NULL,
  weekday INTEGER,
  override_date TEXT,
  start_min INTEGER,
  end_min INTEGER
);

CREATE TABLE event_types (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL,
  member_id INTEGER NOT NULL,
  slug TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  duration_min INTEGER NOT NULL DEFAULT 30,
  location_type TEXT NOT NULL DEFAULT 'video',
  location_detail TEXT,
  buffer_before INTEGER NOT NULL DEFAULT 0,
  buffer_after INTEGER NOT NULL DEFAULT 0,
  min_notice_min INTEGER NOT NULL DEFAULT 240,
  max_per_day INTEGER,
  horizon_days INTEGER NOT NULL DEFAULT 30,
  gate_level TEXT NOT NULL DEFAULT 'open',
  card_on_file INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  og_v INTEGER,
  og_key TEXT,
  headline TEXT,
  assign_mode TEXT NOT NULL DEFAULT 'balanced',
  guest_pick INTEGER NOT NULL DEFAULT 1,
  UNIQUE(account_id, slug)
);

CREATE TABLE event_hosts (
  event_type_id INTEGER NOT NULL,
  member_id INTEGER NOT NULL,
  pos INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (event_type_id, member_id)
);

CREATE TABLE bookings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL,
  event_type_id INTEGER NOT NULL,
  member_id INTEGER NOT NULL,
  booker_name TEXT NOT NULL,
  booker_email TEXT NOT NULL,
  booker_tz TEXT,
  notes TEXT,
  start_utc INTEGER NOT NULL,
  end_utc INTEGER NOT NULL,
  status TEXT NOT NULL,
  code_hash TEXT,
  code_tries INTEGER NOT NULL DEFAULT 0,
  hold_until INTEGER,
  manage_token TEXT NOT NULL UNIQUE,
  ext_provider TEXT,
  ext_event_id TEXT,
  ext_calendar_id INTEGER,
  meet_url TEXT,
  ip TEXT,
  reminded_24 INTEGER NOT NULL DEFAULT 0,
  reminded_1 INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  confirmed_at INTEGER,
  cancelled_at INTEGER,
  booker_phone TEXT
);

CREATE TABLE blocks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  reason TEXT,
  created_at INTEGER NOT NULL,
  UNIQUE(account_id, kind, value)
);

CREATE TABLE events_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL,
  booking_id INTEGER,
  event_type_id INTEGER,
  type TEXT NOT NULL,
  detail TEXT,
  ts INTEGER NOT NULL
);

CREATE INDEX idx_avail_member ON availability(member_id);
CREATE INDEX idx_book_email ON bookings(booker_email);
CREATE INDEX idx_book_member_time ON bookings(member_id, start_utc);
CREATE INDEX idx_book_status_time ON bookings(status, start_utc);
CREATE INDEX idx_log_account_ts ON events_log(account_id, ts);
