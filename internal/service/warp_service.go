package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

// WarpIdentity 是单个 ocpx2xx 端口的专属 Cloudflare WARP 设备身份。
// 每个 41000+ 端口持有独立 WireGuard 密钥对 / IPv6 / DeviceID / AccountID，
// 使出口在 Cloudflare 侧呈现为完全不同的设备与用户，规避同用户风控。
type WarpIdentity struct {
	Port          int    `json:"port"`           // WARP 链监听端口 (41000+)
	NodePort      int    `json:"nodePort"`       // 前置直连节点端口 (40000+)
	RawNode       string `json:"rawNode,omitempty"`
	PrivateKey    string `json:"privateKey"`
	PublicKey     string `json:"publicKey"`
	PeerPublicKey string `json:"peerPublicKey,omitempty"`
	AddressV4     string `json:"addressV4"`
	AddressV6     string `json:"addressV6,omitempty"`
	DeviceID      string `json:"deviceId,omitempty"`
	AccountID     string `json:"accountId,omitempty"`
	Endpoint      string `json:"endpoint"`
}

type WarpStatus struct {
	Enabled        bool     `json:"enabled"`
	SeedPath       string   `json:"seedPath"`
	Registered     int      `json:"registered"`
	UniqueKeys     int      `json:"uniqueKeys"`
	UniqueIPv6     int      `json:"uniqueIPv6"`
	WireguardNodes int      `json:"wireguardNodes"`
	MissingPorts   []int    `json:"missingPorts"`
	DuplicatedKeys []string `json:"duplicatedKeys,omitempty"`
}

type WarpStore interface {
	ListWarpRegistrations(ctx context.Context) ([]WarpIdentity, error)
	UpsertWarpRegistrations(ctx context.Context, items []WarpIdentity) error
}

type WarpService struct {
	store    WarpStore
	seedPath string
}

func NewWarpService(store WarpStore, seedPath string) *WarpService {
	return &WarpService{store: store, seedPath: strings.TrimSpace(seedPath)}
}

func (s *WarpService) SeedPath() string {
	if s == nil {
		return ""
	}
	return s.seedPath
}

// SeedFromJSON 从 generated/warp_identities.json 导入/刷新差异化身份到 DB。
// JSON 兼容两种 schema：带 idx 的完整版与不带 idx 的精简版。
func (s *WarpService) SeedFromJSON(ctx context.Context) (int, error) {
	if s == nil || strings.TrimSpace(s.seedPath) == "" {
		return 0, errors.New("warp seed path is not configured")
	}
	raw, err := os.ReadFile(s.seedPath)
	if err != nil {
		return 0, fmt.Errorf("read warp seed failed: %w", err)
	}
	var doc map[string]map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, fmt.Errorf("parse warp seed failed: %w", err)
	}
	items := make([]WarpIdentity, 0, len(doc))
	for key, fields := range doc {
		port := intValue(fields["warp_port"])
		if port <= 0 {
			port = atoiDefault(key)
		}
		nodePort := intValue(fields["port"])
		priv := strings.TrimSpace(stringValue(fields["priv"]))
		pub := strings.TrimSpace(stringValue(fields["pub"]))
		if port <= 0 || priv == "" || pub == "" {
			continue
		}
		endpoint := "162.159.192.1:2408"
		items = append(items, WarpIdentity{
			Port:          port,
			NodePort:      nodePort,
			RawNode:       strings.TrimSpace(stringValue(fields["raw_node"])),
			PrivateKey:    priv,
			PublicKey:     pub,
			PeerPublicKey: strings.TrimSpace(stringValue(fields["peer_pub"])),
			AddressV4:     firstNonEmptyString(strings.TrimSpace(stringValue(fields["v4"])), "172.16.0.2"),
			AddressV6:     strings.TrimSpace(stringValue(fields["v6"])),
			DeviceID:      strings.TrimSpace(stringValue(fields["device_id"])),
			AccountID:     strings.TrimSpace(stringValue(fields["account_id"])),
			Endpoint:      endpoint,
		})
	}
	if len(items) == 0 {
		return 0, errors.New("warp seed contains no usable identities")
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Port < items[j].Port })
	if err := s.store.UpsertWarpRegistrations(ctx, items); err != nil {
		return 0, err
	}
	return len(items), nil
}

// ensureSeeded：DB 无任何注册且种子文件存在时自动导入。
func (s *WarpService) ensureSeeded(ctx context.Context) error {
	items, err := s.store.ListWarpRegistrations(ctx)
	if err != nil {
		return err
	}
	if len(items) > 0 || strings.TrimSpace(s.seedPath) == "" {
		return nil
	}
	info, statErr := os.Stat(s.seedPath)
	if statErr != nil || info.IsDir() {
		return nil
	}
	_, err = s.SeedFromJSON(ctx)
	return err
}

// IdentityByPort 返回 41000+ 端口 → 差异化身份映射（必要时先自动播种）。
func (s *WarpService) IdentityByPort(ctx context.Context) (map[int]WarpIdentity, error) {
	if s == nil {
		return map[int]WarpIdentity{}, nil
	}
	if err := s.ensureSeeded(ctx); err != nil {
		return nil, err
	}
	items, err := s.store.ListWarpRegistrations(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int]WarpIdentity, len(items))
	for _, item := range items {
		out[item.Port] = item
	}
	return out, nil
}

// Status 汇总当前差异化状态；wireguardPorts 为 DB 中 wireguard 节点端口集合。
func (s *WarpService) Status(ctx context.Context, wireguardPorts []int) (*WarpStatus, error) {
	if s == nil {
		return nil, errors.New("warp service is not available")
	}
	if err := s.ensureSeeded(ctx); err != nil {
		return nil, err
	}
	items, err := s.store.ListWarpRegistrations(ctx)
	if err != nil {
		return nil, err
	}
	byPort := make(map[int]WarpIdentity, len(items))
	for _, item := range items {
		byPort[item.Port] = item
	}
	keys := make(map[string]int)
	v6s := make(map[string]int)
	for _, item := range items {
		keys[item.PrivateKey]++
		v6 := item.AddressV6
		if v6 == "" {
			v6 = item.AddressV4
		}
		v6s[v6]++
	}
	status := &WarpStatus{
		Enabled:        true,
		SeedPath:       s.seedPath,
		Registered:     len(items),
		UniqueKeys:     len(keys),
		UniqueIPv6:     len(v6s),
		WireguardNodes: len(wireguardPorts),
	}
	for port, count := range keys {
		if count > 1 {
			status.DuplicatedKeys = append(status.DuplicatedKeys, port)
		}
	}
	sort.Slice(status.DuplicatedKeys, func(i, j int) bool { return status.DuplicatedKeys[i] < status.DuplicatedKeys[j] })
	for _, port := range wireguardPorts {
		if _, ok := byPort[port]; !ok {
			status.MissingPorts = append(status.MissingPorts, port)
		}
	}
	sort.Slice(status.MissingPorts, func(i, j int) bool { return status.MissingPorts[i] < status.MissingPorts[j] })
	return status, nil
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func atoiDefault(raw string) int {
	value := 0
	for _, ch := range strings.TrimSpace(raw) {
		if ch < '0' || ch > '9' {
			return 0
		}
		value = value*10 + int(ch-'0')
	}
	return value
}
