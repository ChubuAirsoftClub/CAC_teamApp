package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/middleware"
	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/store"
)

func setupTestServer() (http.Handler, *store.MemoryStore) {
	ms := store.NewMemoryStore()
	h := NewAPIHandler(ms)
	mux := http.NewServeMux()
	h.RegisterAPIRoutes(mux)

	var root http.Handler = h.RequireAdmin(mux)
	root = middleware.SecurityAndCORS(root)
	return root, ms
}

func doJSONReq(srv http.Handler, method, path string, body any, cookies []*http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestDefaultDenyAndCORS(t *testing.T) {
	srv, _ := setupTestServer()

	// 未認証の管理者エンドポイントはすべて 401
	protected := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/auth/me"},
		{http.MethodGet, "/api/admin/state"},
		{http.MethodPost, "/api/admin/points/add"},
		{http.MethodPost, "/api/admin/points/adjust"},
		{http.MethodPost, "/api/admin/points/reset"},
		{http.MethodPost, "/api/admin/reset-all"},
		{http.MethodPost, "/api/admin/members"},
		{http.MethodPut, "/api/admin/members/p1"},
		{http.MethodDelete, "/api/admin/members/p1"},
		{http.MethodPost, "/api/admin/teams"},
		{http.MethodDelete, "/api/admin/teams/t1"},
		{http.MethodPost, "/api/admin/teams/auto-assign"},
		{http.MethodPost, "/api/admin/point-rules"},
		{http.MethodDelete, "/api/admin/point-rules/r1"},
		{http.MethodPost, "/api/admin/game-rules"},
		{http.MethodPut, "/api/admin/game-rules/gr1"},
		{http.MethodDelete, "/api/admin/game-rules/gr1"},
	}

	for _, ep := range protected {
		rec := doJSONReq(srv, ep.method, ep.path, nil, nil, map[string]string{"X-Requested-With": "XMLHttpRequest"})
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: expected 401, got %d", ep.method, ep.path, rec.Code)
		}
	}

	// 不正オリジンの変更リクエストは 403
	recBadOrigin := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "ADMIN",
		"password":   "cac-admin-2026",
	}, nil, map[string]string{"Origin": "https://evil.example.com"})
	if recBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad origin, got %d", recBadOrigin.Code)
	}

	// Cloud Run ホストの同一オリジンは許可される
	reqCR := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"identifier":"ADMIN","password":"cac-admin-2026"}`))
	reqCR.Host = "teaming-chubu-airsoft-app-123.asia-northeast1.run.app"
	reqCR.Header.Set("Origin", "https://teaming-chubu-airsoft-app-123.asia-northeast1.run.app")
	reqCR.Header.Set("Content-Type", "application/json")
	recCR := httptest.NewRecorder()
	srv.ServeHTTP(recCR, reqCR)
	if recCR.Code != http.StatusOK {
		t.Fatalf("expected 200 for Cloud Run same-origin, got %d (%s)", recCR.Code, recCR.Body.String())
	}
}

func TestAdminAuthAndCSRF(t *testing.T) {
	srv, ms := setupTestServer()

	// 一般部員と初回パスワード変更必須管理者をシード
	regHash, _ := bcrypt.GenerateFromPassword([]byte("regular-pass"), bcrypt.MinCost)
	ms.SeedMember(model.AdminMember{
		ID: "reg-1", Name: "一般部員", EmployeeNumber: "E001", Role: "regular", PasswordHash: string(regHash),
	})
	ms.SeedMember(model.AdminMember{
		ID: "adm-pw", Name: "仮パス管理者", EmployeeNumber: "ADMIN2", Role: model.RoleAdmin, PasswordHash: string(regHash), MustChangePassword: true,
	})

	// 一般部員は 403
	recReg := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "E001", "password": "regular-pass",
	}, nil, nil)
	if recReg.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin, got %d", recReg.Code)
	}

	// 初回PW変更必須は 403
	recMust := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "ADMIN2", "password": "regular-pass",
	}, nil, nil)
	if recMust.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for must_change_password, got %d", recMust.Code)
	}

	// 誤パスワードは 401
	recBad := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "ADMIN", "password": "wrong",
	}, nil, nil)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", recBad.Code)
	}

	// 正常ログイン
	recOK := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "ADMIN", "password": "cac-admin-2026",
	}, nil, nil)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on login, got %d", recOK.Code)
	}
	cookies := recOK.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	// X-Requested-With なしの変更系リクエストは Cookie だけでは拒否（CSRF対策）
	recNoCSRF := doJSONReq(srv, http.MethodPost, "/api/admin/points/reset", nil, cookies, nil)
	if recNoCSRF.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without X-Requested-With, got %d", recNoCSRF.Code)
	}

	// URL クエリトークンは拒否
	recQuery := doJSONReq(srv, http.MethodGet, "/api/admin/state?token="+cookies[0].Value, nil, nil, nil)
	if recQuery.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for query token, got %d", recQuery.Code)
	}

	// ログアウトでセッション無効化
	recLogout := doJSONReq(srv, http.MethodPost, "/api/auth/logout", nil, cookies, map[string]string{"X-Requested-With": "XMLHttpRequest"})
	if recLogout.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", recLogout.Code)
	}
	recAfter := doJSONReq(srv, http.MethodGet, "/api/auth/me", nil, cookies, nil)
	if recAfter.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", recAfter.Code)
	}
}

func TestGameplayFlowAndPublicStatePrivacy(t *testing.T) {
	srv, _ := setupTestServer()
	csrf := map[string]string{"X-Requested-With": "XMLHttpRequest"}

	recLogin := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "管理者", "password": "cac-admin-2026",
	}, nil, nil)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("login failed: %d", recLogin.Code)
	}
	cookies := recLogin.Result().Cookies()

	// 部員登録（Lv.8 と Lv.2、さらに非参加部員1名）
	recM1 := doJSONReq(srv, http.MethodPost, "/api/admin/members", map[string]any{"names": []string{"才間", "永塘"}, "level": 8}, cookies, csrf)
	if recM1.Code != http.StatusOK {
		t.Fatalf("add members failed: %d %s", recM1.Code, recM1.Body.String())
	}
	recM2 := doJSONReq(srv, http.MethodPost, "/api/admin/members", map[string]any{"names": []string{"眞部", "富田", "欠席者"}, "level": 2}, cookies, csrf)
	if recM2.Code != http.StatusOK {
		t.Fatalf("add bulk members failed: %d", recM2.Code)
	}

	var state model.TacticalData
	_ = json.Unmarshal(recM2.Body.Bytes(), &state)
	if len(state.Players) != 5 {
		t.Fatalf("expected 5 players, got %d", len(state.Players))
	}

	// 欠席者を active=false に更新
	absentID := state.Players[4].ID
	recUpd := doJSONReq(srv, http.MethodPut, "/api/admin/members/"+absentID, map[string]any{"active": false}, cookies, csrf)
	if recUpd.Code != http.StatusOK {
		t.Fatalf("update member failed: %d", recUpd.Code)
	}

	// 自動振り分け実行
	recAssign := doJSONReq(srv, http.MethodPost, "/api/admin/teams/auto-assign", nil, cookies, csrf)
	if recAssign.Code != http.StatusOK {
		t.Fatalf("auto-assign failed: %d %s", recAssign.Code, recAssign.Body.String())
	}
	_ = json.Unmarshal(recAssign.Body.Bytes(), &state)

	teamCounts := map[string]int{}
	for _, p := range state.Players {
		if p.ID == absentID && p.TeamID != "" {
			t.Fatalf("inactive player should have empty teamId, got %q", p.TeamID)
		}
		if p.Active {
			if p.TeamID == "" {
				t.Fatalf("active player %s was not assigned", p.Name)
			}
			teamCounts[p.TeamID]++
		}
	}
	if teamCounts["team_red"] != 2 || teamCounts["team_yellow"] != 2 {
		t.Fatalf("expected balanced 2-2 split, got %+v", teamCounts)
	}

	// チーム一括加点
	recAddTeam := doJSONReq(srv, http.MethodPost, "/api/admin/points/add", map[string]any{
		"targetType": "team",
		"targetId":   "team_red",
		"reason":     "チーム勝利",
		"pts":        10,
	}, cookies, csrf)
	if recAddTeam.Code != http.StatusOK {
		t.Fatalf("add team points failed: %d", recAddTeam.Code)
	}

	// ゲームルール CRUD
	recRule := doJSONReq(srv, http.MethodPost, "/api/admin/game-rules", map[string]string{
		"title": "フラッグ戦", "desc": "敵フラッグを取ったら勝利",
	}, cookies, csrf)
	if recRule.Code != http.StatusOK {
		t.Fatalf("add game rule failed: %d", recRule.Code)
	}
	_ = json.Unmarshal(recRule.Body.Bytes(), &state)
	if len(state.GameRules) != 1 || state.GameRules[0].Title != "フラッグ戦" {
		t.Fatalf("unexpected game rules: %+v", state.GameRules)
	}

	// 公開 API に level や pointRules が含まれないこと、ETag / 304 が機能することを確認
	recPub := doJSONReq(srv, http.MethodGet, "/api/state", nil, nil, nil)
	if recPub.Code != http.StatusOK {
		t.Fatalf("public state failed: %d", recPub.Code)
	}
	pubBody := recPub.Body.String()
	if strings.Contains(pubBody, `"level"`) || strings.Contains(pubBody, `"pointRules"`) {
		t.Fatalf("public state leaked sensitive fields: %s", pubBody)
	}
	etag := recPub.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag header on /api/state")
	}
	rec304 := doJSONReq(srv, http.MethodGet, "/api/state", nil, nil, map[string]string{"If-None-Match": etag})
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", rec304.Code)
	}
}
