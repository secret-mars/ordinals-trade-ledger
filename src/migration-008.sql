-- Migration 008: stop full-table scans in the 5-minute watcher.
-- D1 bills rows read, not rows returned. On 2026-12-16 this database read
-- 9,089,580 rows in 1,205 read queries (about 7,500 per query), over the free
-- tier's 5,000,000/day for the whole account, which then blocks every D1 read
-- on the account until midnight UTC.
--
-- 1. findPreviousHolder looks up agent_inscriptions by inscription_id alone;
--    the primary key is (btc_address, inscription_id), so that was a full scan.
CREATE INDEX IF NOT EXISTS idx_agent_inscriptions_inscription ON agent_inscriptions(inscription_id);
-- 2. findPreviousHolder also matches agents.taproot_address, which had no index.
CREATE INDEX IF NOT EXISTS idx_agents_taproot ON agents(taproot_address);
-- 3. The watcher read every agent each run to pick a batch of 15. It now pages
--    with a cursor kept here.
CREATE TABLE IF NOT EXISTS watcher_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
