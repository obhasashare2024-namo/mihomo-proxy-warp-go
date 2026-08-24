package api

import (
	"net/http"
	"strings"
)

// warpStatus GET /api/v1/admin/warp/status
// 汇报 ocpx2xx 差异化 WARP 落地链状态：注册数/唯一密钥数/缺失端口。
func (h *ControlHandler) warpStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	nodes, err := h.nodes.List(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	wireguardPorts := make([]int, 0)
	for _, node := range nodes {
		if strings.EqualFold(strings.TrimSpace(node.Protocol), "wireguard") {
			wireguardPorts = append(wireguardPorts, node.Port)
		}
	}
	status, err := h.warp.Status(r.Context(), wireguardPorts)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// warpSeed POST /api/v1/admin/warp/seed
// 从 generated/warp_identities.json 重新导入差异化身份并触发一次配置同步。
func (h *ControlHandler) warpSeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	imported, err := h.warp.SeedFromJSON(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sync, syncErr := h.mihomoConfig.Sync(r.Context())
	if syncErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"imported": imported,
			"sync":     nil,
			"warning":  syncErr.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"imported": imported,
		"sync":     sync,
	})
}
