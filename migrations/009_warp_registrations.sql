-- 009_warp_registrations.sql
-- ocpx2xx 差异化 WARP 落地链：每个 2xx 端口(41000+)绑定专属 Cloudflare WARP 设备身份
-- (独立 WireGuard 密钥 + 独立 IPv6 + 独立 DeviceID/AccountID)，避免同用户风控。
CREATE TABLE IF NOT EXISTS warp_registrations (
  port INTEGER PRIMARY KEY,
  node_port INTEGER NOT NULL,
  raw_node TEXT,
  private_key TEXT NOT NULL,
  public_key TEXT NOT NULL,
  peer_public_key TEXT NOT NULL DEFAULT '',
  address_v4 TEXT NOT NULL DEFAULT '172.16.0.2',
  address_v6 TEXT,
  device_id TEXT,
  account_id TEXT,
  endpoint TEXT NOT NULL DEFAULT '162.159.192.1:2408',
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_warp_registrations_node_port ON warp_registrations(node_port);
