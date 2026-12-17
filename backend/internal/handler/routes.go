package handler

import "net/http"

// RegisterAPIRoutes はヘルスチェックおよび全 API エンドポイントを ServeMux へ登録します
func (h *APIHandler) RegisterAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", h.HealthHandler)
	mux.HandleFunc("GET /api/state", h.GetPublicState)

	// 認証ルート
	mux.HandleFunc("POST /api/auth/login", h.Login)
	mux.HandleFunc("GET /api/auth/sso/start", h.StartSSO)
	mux.HandleFunc("GET /api/auth/sso/callback", h.SSOCallback)
	mux.HandleFunc("GET /api/auth/me", h.GetCurrentAdmin)
	mux.HandleFunc("POST /api/auth/logout", h.Logout)

	// 管理者専用ルート
	mux.HandleFunc("GET /api/admin/state", h.GetAdminState)
	mux.HandleFunc("POST /api/admin/points/add", h.AddPoints)
	mux.HandleFunc("POST /api/admin/points/adjust", h.AdjustPoints)
	mux.HandleFunc("POST /api/admin/points/reset", h.ResetPoints)
	mux.HandleFunc("POST /api/admin/reset-all", h.ResetAll)

	mux.HandleFunc("POST /api/admin/members", h.AddMembers)
	mux.HandleFunc("POST /api/admin/members/sync-checkins", h.SyncTodayCheckIns)
	mux.HandleFunc("GET /api/admin/members/{id}/detail", h.GetMemberDetail)
	mux.HandleFunc("PUT /api/admin/members/{id}", h.UpdateMember)
	mux.HandleFunc("DELETE /api/admin/members/{id}", h.DeleteMember)

	mux.HandleFunc("POST /api/admin/teams", h.AddTeam)
	mux.HandleFunc("DELETE /api/admin/teams/{id}", h.DeleteTeam)
	mux.HandleFunc("POST /api/admin/teams/auto-assign", h.AutoAssignTeams)

	mux.HandleFunc("POST /api/admin/point-rules", h.AddPointRule)
	mux.HandleFunc("DELETE /api/admin/point-rules/{id}", h.DeletePointRule)

	mux.HandleFunc("POST /api/admin/game-rules", h.AddGameRule)
	mux.HandleFunc("PUT /api/admin/game-rules/{id}", h.UpdateGameRule)
	mux.HandleFunc("DELETE /api/admin/game-rules/{id}", h.DeleteGameRule)
}
