package handler

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/store"
)

type authMemberContextKey struct{}

// APIHandler は全 API エンドポイントのハンドラです
type APIHandler struct {
	Store store.Store
}

// NewAPIHandler は新しい APIHandler を生成します
func NewAPIHandler(s store.Store) *APIHandler {
	return &APIHandler{Store: s}
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func isSecureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || os.Getenv("K_SERVICE") != ""
}

func sessionCookieName(r *http.Request) string {
	if isSecureRequest(r) {
		return "__Host-session_token"
	}
	return "session_token"
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	secure := isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName(r),
		Value:    token,
		Path:     "/",
		MaxAge:   7 * 24 * 3600,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	if secure {
		http.SetCookie(w, &http.Cookie{
			Name:     "session_token",
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		})
	}
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	secure := isSecureRequest(r)
	for _, name := range []string{"__Host-session_token", "session_token"} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
}

func extractToken(r *http.Request) string {
	if parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2); len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return strings.TrimSpace(parts[1])
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Header.Get("X-Requested-With") != "" {
		if cookie, err := r.Cookie("__Host-session_token"); err == nil && cookie.Value != "" {
			return strings.TrimSpace(cookie.Value)
		}
		if cookie, err := r.Cookie("session_token"); err == nil && cookie.Value != "" {
			return strings.TrimSpace(cookie.Value)
		}
	}
	return ""
}

// IsPublicAPIRoute は未認証アクセスを許可するルートのみ true を返します（Default-Deny）
func IsPublicAPIRoute(method, path string) bool {
	if !strings.HasPrefix(path, "/api/") {
		return true
	}
	return (method == http.MethodGet && (path == "/api/state" || path == "/api/auth/sso/start" || path == "/api/auth/sso/callback")) ||
		(method == http.MethodPost && path == "/api/auth/login")
}

// RequireAdmin は公開ルート以外の全 /api/* に対して有効な管理者セッションを必須とします
func (h *APIHandler) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsPublicAPIRoute(r.Method, r.URL.Path) {
			if r.URL.Query().Get("token") != "" || r.URL.Query().Get("session_token") != "" {
				writeError(w, http.StatusUnauthorized, "トークンのURLクエリ指定は許可されていません")
				return
			}
			token := extractToken(r)
			if token == "" {
				writeError(w, http.StatusUnauthorized, "管理者ログインが必要です")
				return
			}
			admin, ok := h.Store.GetAdminBySession(r.Context(), token)
			if !ok {
				writeError(w, http.StatusUnauthorized, "管理者ログインが必要です")
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), authMemberContextKey{}, admin))
		}
		next.ServeHTTP(w, r)
	})
}

func (h *APIHandler) getAuthAdmin(r *http.Request) (model.AdminMember, bool) {
	m, ok := r.Context().Value(authMemberContextKey{}).(model.AdminMember)
	return m, ok && m.ID != ""
}

func makeETag(updatedAt string) string {
	if updatedAt == "" {
		return `"init"`
	}
	return `"` + updatedAt + `"`
}

func checkNotModified(w http.ResponseWriter, r *http.Request, updatedAt string) bool {
	etag := makeETag(updatedAt)
	w.Header().Set("ETag", etag)
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" && inm == etag {
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	return false
}

func newPrefixedID(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return prefix + strconv.FormatInt(time.Now().UnixMilli(), 10) + "_" + hex.EncodeToString(b)
}

func handleMutateError(w http.ResponseWriter, err error, fallbackMsg string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, store.ErrBadRequest):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		slog.Error(fallbackMsg, "error", err)
		writeError(w, http.StatusInternalServerError, fallbackMsg)
	}
}

func (h *APIHandler) HealthHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *APIHandler) GetPublicState(w http.ResponseWriter, r *http.Request) {
	state, err := h.Store.GetState(r.Context())
	if err != nil {
		slog.Error("公開状態の取得に失敗しました", "error", err)
		writeError(w, http.StatusInternalServerError, "データの取得に失敗しました")
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	if checkNotModified(w, r, state.UpdatedAt) {
		return
	}
	writeJSON(w, http.StatusOK, model.ToPublicState(state))
}

func (h *APIHandler) GetAdminState(w http.ResponseWriter, r *http.Request) {
	state, err := h.Store.GetState(r.Context())
	if err != nil {
		slog.Error("管理者用状態の取得に失敗しました", "error", err)
		writeError(w, http.StatusInternalServerError, "データの取得に失敗しました")
		return
	}
	w.Header().Set("Cache-Control", "no-cache, private")
	if checkNotModified(w, r, state.UpdatedAt) {
		return
	}
	writeJSON(w, http.StatusOK, state)
}

type loginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

func (h *APIHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "社員番号（または名前）とパスワードを入力してください")
		return
	}

	admin, sess, err := h.Store.AuthenticateAdmin(r.Context(), identifier, req.Password)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrUnauthorized):
			writeError(w, http.StatusUnauthorized, "社員番号（または名前）またはパスワードが正しくありません")
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "管理者権限がありません")
		case errors.Is(err, store.ErrPasswordChangeReq):
			writeError(w, http.StatusForbidden, "base.chubu-airsoft-club.app で初回パスワード変更を完了してください")
		default:
			slog.Error("ログイン処理に失敗しました", "error", err)
			writeError(w, http.StatusInternalServerError, "ログイン処理に失敗しました")
		}
		return
	}

	setSessionCookie(w, r, sess.Token)
	writeJSON(w, http.StatusOK, map[string]any{"member": admin})
}

func (h *APIHandler) GetCurrentAdmin(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.getAuthAdmin(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "管理者ログインが必要です")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"member": admin})
}

func (h *APIHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if token := extractToken(r); token != "" {
		_ = h.Store.DeleteSession(r.Context(), token)
	}
	clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func ssoStateCookieName(r *http.Request) string {
	if isSecureRequest(r) {
		return "__Host-sso_state"
	}
	return "sso_state"
}

func clearSSOStateCookies(w http.ResponseWriter, r *http.Request) {
	secure := isSecureRequest(r)
	for _, name := range []string{"__Host-sso_state", "sso_state"} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
}

// StartSSO は base.chubu-airsoft-club.app へのワンタイム SSO 認証を開始します
func (h *APIHandler) StartSSO(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		writeError(w, http.StatusInternalServerError, "SSO状態の生成に失敗しました")
		return
	}
	state := hex.EncodeToString(b)

	http.SetCookie(w, &http.Cookie{
		Name:     ssoStateCookieName(r),
		Value:    state,
		Path:     "/",
		MaxAge:   300,
		HttpOnly: true,
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
	})

	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("BASE_APP_URL")), "/")
	if baseURL == "" {
		baseURL = "https://base.chubu-airsoft-club.app"
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, baseURL+"/?sso=teaming&state="+url.QueryEscape(state), http.StatusFound)
}

// SSOCallback は base から返されたワンタイム SSO コードを検証・消費して管理者セッションを発行します
func (h *APIHandler) SSOCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	var cookieState string
	if c, err := r.Cookie(ssoStateCookieName(r)); err == nil {
		cookieState = strings.TrimSpace(c.Value)
	}
	clearSSOStateCookies(w, r)

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	queryState := strings.TrimSpace(r.URL.Query().Get("state"))
	if code == "" || queryState == "" || cookieState == "" ||
		len(queryState) != len(cookieState) ||
		subtle.ConstantTimeCompare([]byte(queryState), []byte(cookieState)) != 1 {
		http.Redirect(w, r, "/admin?sso_error=1", http.StatusFound)
		return
	}

	_, sess, err := h.Store.ConsumeSSOCode(r.Context(), code, "teaming", queryState)
	if err != nil {
		http.Redirect(w, r, "/admin?sso_error=1", http.StatusFound)
		return
	}

	setSessionCookie(w, r, sess.Token)
	http.Redirect(w, r, "/admin", http.StatusFound)
}

type addPointsRequest struct {
	TargetType string `json:"targetType"`
	TargetID   string `json:"targetId"`
	Reason     string `json:"reason"`
	Pts        int    `json:"pts"`
}

func (h *APIHandler) AddPoints(w http.ResponseWriter, r *http.Request) {
	var req addPointsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" || utf8.RuneCountInString(reason) > 100 {
		writeError(w, http.StatusBadRequest, "ポイント項目名が不正です")
		return
	}
	if req.Pts < -1000 || req.Pts > 1000 {
		writeError(w, http.StatusBadRequest, "ポイント数は -1000〜1000 の範囲で指定してください")
		return
	}

	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		switch req.TargetType {
		case "team":
			var targetTeam *model.Team
			for i := range s.Teams {
				if s.Teams[i].ID == req.TargetID {
					targetTeam = &s.Teams[i]
					break
				}
			}
			if targetTeam == nil {
				return fmt.Errorf("%w: チームが見つかりません", store.ErrNotFound)
			}
			count := 0
			for i := range s.Players {
				if s.Players[i].TeamID == req.TargetID {
					s.Players[i].Points = max(0, s.Players[i].Points+req.Pts)
					count++
				}
			}
			if count == 0 {
				return fmt.Errorf("%w: このチームには部員が所属していません", store.ErrBadRequest)
			}
			entry := model.LogEntry{
				TargetName: "[チーム] " + targetTeam.Name,
				Reason:     fmt.Sprintf("%s (%d名全員)", reason, count),
				Pts:        req.Pts,
			}
			s.GlobalLogs = append([]model.LogEntry{entry}, s.GlobalLogs...)
		case "individual":
			var targetPlayer *model.Player
			for i := range s.Players {
				if s.Players[i].ID == req.TargetID {
					targetPlayer = &s.Players[i]
					break
				}
			}
			if targetPlayer == nil {
				return fmt.Errorf("%w: 部員が見つかりません", store.ErrNotFound)
			}
			targetPlayer.Points = max(0, targetPlayer.Points+req.Pts)
			entry := model.LogEntry{
				TargetName: targetPlayer.Name,
				Reason:     reason,
				Pts:        req.Pts,
			}
			s.GlobalLogs = append([]model.LogEntry{entry}, s.GlobalLogs...)
		default:
			return fmt.Errorf("%w: 対象種別が不正です", store.ErrBadRequest)
		}
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "ポイントの加算に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type adjustPointsRequest struct {
	PlayerID string `json:"playerId"`
	Delta    int    `json:"delta"`
}

func (h *APIHandler) AdjustPoints(w http.ResponseWriter, r *http.Request) {
	var req adjustPointsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	if req.Delta < -1000 || req.Delta > 1000 {
		writeError(w, http.StatusBadRequest, "調整値は -1000〜1000 の範囲で指定してください")
		return
	}

	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		for i := range s.Players {
			if s.Players[i].ID == req.PlayerID {
				s.Players[i].Points = max(0, s.Players[i].Points+req.Delta)
				return nil
			}
		}
		return fmt.Errorf("%w: 部員が見つかりません", store.ErrNotFound)
	})
	if err != nil {
		handleMutateError(w, err, "ポイント調整に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *APIHandler) ResetPoints(w http.ResponseWriter, r *http.Request) {
	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		for i := range s.Players {
			s.Players[i].Points = 0
		}
		s.GlobalLogs = []model.LogEntry{}
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "ポイントリセットに失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *APIHandler) ResetAll(w http.ResponseWriter, r *http.Request) {
	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		s.Players = []model.Player{}
		s.Teams = model.DefaultTeams()
		s.GlobalLogs = []model.LogEntry{}
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "全削除リセットに失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type addMembersRequest struct {
	Names []string `json:"names"`
	Level int      `json:"level"`
}

func (h *APIHandler) AddMembers(w http.ResponseWriter, r *http.Request) {
	var req addMembersRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	if !model.IsValidLevel(req.Level) {
		writeError(w, http.StatusBadRequest, "レベルは 1〜10 の範囲で指定してください")
		return
	}
	cleanNames := make([]string, 0, len(req.Names))
	for _, raw := range req.Names {
		n := strings.TrimSpace(raw)
		if n == "" {
			continue
		}
		if utf8.RuneCountInString(n) > 50 {
			writeError(w, http.StatusBadRequest, "部員名は50文字以内で指定してください")
			return
		}
		cleanNames = append(cleanNames, n)
	}
	if len(cleanNames) == 0 {
		writeError(w, http.StatusBadRequest, "登録する部員名を入力してください")
		return
	}

	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		for _, n := range cleanNames {
			s.Players = append(s.Players, model.Player{
				ID:     newPrefixedID("p_"),
				Name:   n,
				Level:  req.Level,
				TeamID: "",
				Points: 0,
				Active: true,
			})
		}
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "部員登録に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type updateMemberRequest struct {
	Level  *int    `json:"level"`
	TeamID *string `json:"teamId"`
	Active *bool   `json:"active"`
}

func (h *APIHandler) UpdateMember(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "部員IDが必要です")
		return
	}
	var req updateMemberRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	if req.Level != nil && !model.IsValidLevel(*req.Level) {
		writeError(w, http.StatusBadRequest, "レベルは 1〜10 の範囲で指定してください")
		return
	}

	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		var target *model.Player
		for i := range s.Players {
			if s.Players[i].ID == id {
				target = &s.Players[i]
				break
			}
		}
		if target == nil {
			return fmt.Errorf("%w: 部員が見つかりません", store.ErrNotFound)
		}
		if req.TeamID != nil && *req.TeamID != "" {
			teamExists := false
			for _, t := range s.Teams {
				if t.ID == *req.TeamID {
					teamExists = true
					break
				}
			}
			if !teamExists {
				return fmt.Errorf("%w: 指定されたチームが見つかりません", store.ErrBadRequest)
			}
		}
		if req.Level != nil {
			target.Level = *req.Level
		}
		if req.TeamID != nil {
			target.TeamID = *req.TeamID
		}
		if req.Active != nil {
			target.Active = *req.Active
		}
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "部員情報の更新に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *APIHandler) DeleteMember(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		filtered := make([]model.Player, 0, len(s.Players))
		found := false
		for _, p := range s.Players {
			if p.ID == id {
				found = true
				continue
			}
			filtered = append(filtered, p)
		}
		if !found {
			return fmt.Errorf("%w: 部員が見つかりません", store.ErrNotFound)
		}
		s.Players = filtered
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "部員の削除に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type addTeamRequest struct {
	Name  string `json:"name"`
	Color string `json:"color"`
}

func (h *APIHandler) AddTeam(w http.ResponseWriter, r *http.Request) {
	var req addTeamRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 50 {
		writeError(w, http.StatusBadRequest, "チーム名は1〜50文字で入力してください")
		return
	}
	if !model.IsValidTeamColor(req.Color) {
		writeError(w, http.StatusBadRequest, "不正なチームカラーです")
		return
	}

	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		s.Teams = append(s.Teams, model.Team{
			ID:    newPrefixedID("team_"),
			Name:  name,
			Color: req.Color,
		})
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "チーム作成に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *APIHandler) DeleteTeam(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		filtered := make([]model.Team, 0, len(s.Teams))
		found := false
		for _, t := range s.Teams {
			if t.ID == id {
				found = true
				continue
			}
			filtered = append(filtered, t)
		}
		if !found {
			return fmt.Errorf("%w: チームが見つかりません", store.ErrNotFound)
		}
		s.Teams = filtered
		for i := range s.Players {
			if s.Players[i].TeamID == id {
				s.Players[i].TeamID = ""
			}
		}
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "チーム削除に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func shufflePlayersCrypto(players []model.Player) error {
	for i := len(players) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return err
		}
		j := int(jBig.Int64())
		players[i], players[j] = players[j], players[i]
	}
	return nil
}

func (h *APIHandler) AutoAssignTeams(w http.ResponseWriter, r *http.Request) {
	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		if len(s.Teams) == 0 {
			return fmt.Errorf("%w: チームが作成されていません。先にチームを作成してください", store.ErrBadRequest)
		}
		active := make([]model.Player, 0, len(s.Players))
		for _, p := range s.Players {
			if p.Active {
				active = append(active, p)
			}
		}
		if len(active) == 0 {
			return fmt.Errorf("%w: 自動振り分け対象の部員がいません", store.ErrBadRequest)
		}

		if err := shufflePlayersCrypto(active); err != nil {
			return err
		}
		sort.SliceStable(active, func(i, j int) bool {
			return model.NormalizeLevel(active[i].Level) > model.NormalizeLevel(active[j].Level)
		})

		type teamAlloc struct {
			id         string
			count      int
			totalLevel int
		}
		allocs := make([]teamAlloc, len(s.Teams))
		for i, t := range s.Teams {
			allocs[i] = teamAlloc{id: t.ID}
		}

		assignedTeamByPlayer := make(map[string]string, len(active))
		for _, p := range active {
			sort.SliceStable(allocs, func(i, j int) bool {
				if allocs[i].count != allocs[j].count {
					return allocs[i].count < allocs[j].count
				}
				return allocs[i].totalLevel < allocs[j].totalLevel
			})
			assignedTeamByPlayer[p.ID] = allocs[0].id
			allocs[0].count++
			allocs[0].totalLevel += model.NormalizeLevel(p.Level)
		}

		for i := range s.Players {
			if !s.Players[i].Active {
				s.Players[i].TeamID = ""
				continue
			}
			if tid, ok := assignedTeamByPlayer[s.Players[i].ID]; ok {
				s.Players[i].TeamID = tid
			}
		}
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "チーム自動振り分けに失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type addPointRuleRequest struct {
	Target string `json:"target"`
	Name   string `json:"name"`
	Pts    int    `json:"pts"`
}

func (h *APIHandler) AddPointRule(w http.ResponseWriter, r *http.Request) {
	var req addPointRuleRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	if req.Target != "team" && req.Target != "indiv" {
		writeError(w, http.StatusBadRequest, "対象種別が不正です")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		writeError(w, http.StatusBadRequest, "項目名は1〜100文字で入力してください")
		return
	}
	if req.Pts < -1000 || req.Pts > 1000 {
		writeError(w, http.StatusBadRequest, "ポイント数は -1000〜1000 の範囲で指定してください")
		return
	}

	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		s.PointRules = append(s.PointRules, model.PointRule{
			ID:     newPrefixedID("r_"),
			Target: req.Target,
			Name:   name,
			Pts:    req.Pts,
			Icon:   "fa-star",
			Color:  "amber",
		})
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "ポイント項目の追加に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *APIHandler) DeletePointRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		filtered := make([]model.PointRule, 0, len(s.PointRules))
		found := false
		for _, pr := range s.PointRules {
			if pr.ID == id {
				found = true
				continue
			}
			filtered = append(filtered, pr)
		}
		if !found {
			return fmt.Errorf("%w: ポイント項目が見つかりません", store.ErrNotFound)
		}
		s.PointRules = filtered
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "ポイント項目の削除に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type gameRuleRequest struct {
	Title string `json:"title"`
	Desc  string `json:"desc"`
}

func validateGameRuleInput(req gameRuleRequest) (string, string, error) {
	title := strings.TrimSpace(req.Title)
	desc := strings.TrimSpace(req.Desc)
	if title == "" || desc == "" {
		return "", "", errors.New("タイトルと内容の両方を入力してください")
	}
	if utf8.RuneCountInString(title) > 100 {
		return "", "", errors.New("タイトルは100文字以内で入力してください")
	}
	if utf8.RuneCountInString(desc) > 5000 {
		return "", "", errors.New("説明文は5000文字以内で入力してください")
	}
	return title, desc, nil
}

func (h *APIHandler) AddGameRule(w http.ResponseWriter, r *http.Request) {
	var req gameRuleRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	title, desc, err := validateGameRuleInput(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		s.GameRules = append(s.GameRules, model.GameRule{
			ID:    newPrefixedID("gr_"),
			Title: title,
			Desc:  desc,
		})
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "ゲームルールの追加に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *APIHandler) UpdateGameRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req gameRuleRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	title, desc, err := validateGameRuleInput(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		for i := range s.GameRules {
			if s.GameRules[i].ID == id {
				s.GameRules[i].Title = title
				s.GameRules[i].Desc = desc
				return nil
			}
		}
		return fmt.Errorf("%w: ゲームルールが見つかりません", store.ErrNotFound)
	})
	if err != nil {
		handleMutateError(w, err, "ゲームルールの更新に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *APIHandler) DeleteGameRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	updated, err := h.Store.MutateState(r.Context(), func(s *model.TacticalData) error {
		filtered := make([]model.GameRule, 0, len(s.GameRules))
		found := false
		for _, gr := range s.GameRules {
			if gr.ID == id {
				found = true
				continue
			}
			filtered = append(filtered, gr)
		}
		if !found {
			return fmt.Errorf("%w: ゲームルールが見つかりません", store.ErrNotFound)
		}
		s.GameRules = filtered
		return nil
	})
	if err != nil {
		handleMutateError(w, err, "ゲームルールの削除に失敗しました")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}
