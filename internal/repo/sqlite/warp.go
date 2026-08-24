package sqlite

import (
	"context"
	"time"

	"mihomo-proxy/internal/service"
)

func (r *NodeRepository) ListWarpRegistrations(ctx context.Context) ([]service.WarpIdentity, error) {
	rows, err := r.db.QueryContext(ctx, `
SELECT port,node_port,COALESCE(raw_node,''),private_key,public_key,peer_public_key,address_v4,COALESCE(address_v6,''),COALESCE(device_id,''),COALESCE(account_id,''),endpoint
FROM warp_registrations ORDER BY port ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]service.WarpIdentity, 0)
	for rows.Next() {
		var item service.WarpIdentity
		if err := rows.Scan(&item.Port, &item.NodePort, &item.RawNode, &item.PrivateKey, &item.PublicKey, &item.PeerPublicKey, &item.AddressV4, &item.AddressV6, &item.DeviceID, &item.AccountID, &item.Endpoint); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (r *NodeRepository) UpsertWarpRegistrations(ctx context.Context, items []service.WarpIdentity) error {
	if len(items) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback()
	}()

	const stmt = `
INSERT INTO warp_registrations(port,node_port,raw_node,private_key,public_key,peer_public_key,address_v4,address_v6,device_id,account_id,endpoint,updated_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(port) DO UPDATE SET
  node_port=excluded.node_port,
  raw_node=excluded.raw_node,
  private_key=excluded.private_key,
  public_key=excluded.public_key,
  peer_public_key=excluded.peer_public_key,
  address_v4=excluded.address_v4,
  address_v6=excluded.address_v6,
  device_id=excluded.device_id,
  account_id=excluded.account_id,
  endpoint=excluded.endpoint,
  updated_at=excluded.updated_at`
	now := time.Now().UTC().Format(time.RFC3339)
	for _, item := range items {
		if _, err := tx.ExecContext(ctx, stmt,
			item.Port, item.NodePort, item.RawNode, item.PrivateKey, item.PublicKey,
			item.PeerPublicKey, item.AddressV4, item.AddressV6, item.DeviceID, item.AccountID,
			item.Endpoint, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}
