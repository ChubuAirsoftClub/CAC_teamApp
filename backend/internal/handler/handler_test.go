package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/baseclient"
	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/middleware"
	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/store"
)

func setupTestServer() (http.Handler, *store.MemoryStore, *baseclient.MockClient) {
	ms := store.NewMemoryStore()
	bc := baseclient.NewMockClient()
	h := NewAPIHandler(ms, bc)
	mux := http.NewServeMux()
	h.RegisterAPIRoutes(mux)

	var root http.Handler = h.RequireAdmin(mux)
	root = middleware.SecurityAndCORS(root)
	return root, ms, bc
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
	srv, _, _ := setupTestServer()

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
		{http.MethodPost, "/api/admin/members/sync-checkins"},
		{http.MethodGet, "/api/admin/members/m1/detail"},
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

func TestAdminAuthAndCSRFAndBaseDemotion(t *testing.T) {
	srv, _, bc := setupTestServer()

	bc.Members = append(bc.Members,
		baseclient.Member{ID: "reg-1", Name: "一般部員", EmployeeNumber: "E001", Role: "regular", Level: 3},
		baseclient.Member{ID: "adm-2", Name: "副管理者", EmployeeNumber: "ADMIN2", Role: model.RoleAdmin, Level: 6},
	)

	// 一般部員は 403
	recReg := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "E001", "password": bc.AdminPass,
	}, nil, nil)
	if recReg.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin, got %d", recReg.Code)
	}

	// 誤パスワードは 401
	recBad := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "ADMIN", "password": "wrong",
	}, nil, nil)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", recBad.Code)
	}

	// 正常ログイン (副管理者)
	recOK := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "ADMIN2", "password": bc.AdminPass,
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

	// base 側で副管理者が一般部員に降格されたら既存セッションが 401 で即無効化されること
	bc.Members[2].Role = "regular"
	recDemoted := doJSONReq(srv, http.MethodGet, "/api/auth/me", nil, cookies, nil)
	if recDemoted.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after base demotion, got %d", recDemoted.Code)
	}

	// 再ログインしてログアウトでセッション無効化を確認
	recOK2 := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "ADMIN", "password": bc.AdminPass,
	}, nil, nil)
	cookies2 := recOK2.Result().Cookies()
	recLogout := doJSONReq(srv, http.MethodPost, "/api/auth/logout", nil, cookies2, map[string]string{"X-Requested-With": "XMLHttpRequest"})
	if recLogout.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", recLogout.Code)
	}
	recAfter := doJSONReq(srv, http.MethodGet, "/api/auth/me", nil, cookies2, nil)
	if recAfter.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", recAfter.Code)
	}
}

func TestSSoTIntegrationGuestRulesAndPublicPrivacy(t *testing.T) {
	srv, _, bc := setupTestServer()
	csrf := map[string]string{"X-Requested-With": "XMLHttpRequest"}

	// base 部員をセットアップ（管理者 + 正部員2名 + 外部部員1名）
	now := time.Now()
	bc.Members = []baseclient.Member{
		{ID: "admin-1", Name: "管理者", EmployeeNumber: "ADMIN", Role: "admin", Level: 8, CreatedAt: now},
		{ID: "b-1", Name: "ベース太郎", EmployeeNumber: "EMP001", Role: "regular", Level: 9, CreatedAt: now, AttendanceStats: &baseclient.AttendanceStats{AnnualRate: 80.0}},
		{ID: "b-2", Name: "ベース次郎", EmployeeNumber: "EMP002", Role: "regular", Level: 2, CreatedAt: now},
		{ID: "b-3", Name: "未参加花子", EmployeeNumber: "", Role: "external", Level: 4, CreatedAt: now},
	}
	// 当日QR受付済みは admin-1 と b-1 の2名
	bc.TodayCheckIn["admin-1"] = baseclient.CheckInMember{Member: bc.Members[0], EventID: "ev1", EventTitle: "定例会", ScannedAt: now}
	bc.TodayCheckIn["b-1"] = baseclient.CheckInMember{Member: bc.Members[1], EventID: "ev1", EventTitle: "定例会", ScannedAt: now}

	recLogin := doJSONReq(srv, http.MethodPost, "/api/auth/login", map[string]string{
		"identifier": "管理者", "password": bc.AdminPass,
	}, nil, nil)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("login failed: %d", recLogin.Code)
	}
	cookies := recLogin.Result().Cookies()

	// 1. GET /api/admin/state に base 全部員が自動表示され、当日QR受付バッジが付与されていること
	recAdmState := doJSONReq(srv, http.MethodGet, "/api/admin/state", nil, cookies, nil)
	if recAdmState.Code != http.StatusOK {
		t.Fatalf("admin state failed: %d", recAdmState.Code)
	}
	var state model.TacticalData
	_ = json.Unmarshal(recAdmState.Body.Bytes(), &state)
	if len(state.Players) != 4 {
		t.Fatalf("expected 4 base players, got %d", len(state.Players))
	}
	if !state.Players[0].CheckedInToday || !state.Players[1].CheckedInToday || state.Players[2].CheckedInToday {
		t.Fatalf("unexpected checkedInToday flags: %+v", state.Players)
	}

	// 2. base 部員のレベル変更・削除は 400 で拒否されること（Q2=C）
	recBaseLv := doJSONReq(srv, http.MethodPut, "/api/admin/members/b-1", map[string]any{"level": 10}, cookies, csrf)
	if recBaseLv.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when editing base member level, got %d (%s)", recBaseLv.Code, recBaseLv.Body.String())
	}
	recBaseDel := doJSONReq(srv, http.MethodDelete, "/api/admin/members/b-1", nil, cookies, csrf)
	if recBaseDel.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when deleting base member, got %d (%s)", recBaseDel.Code, recBaseDel.Body.String())
	}

	// 3. POST /api/admin/members/sync-checkins で当日QR受付済み部員が active=true になること
	recSync := doJSONReq(srv, http.MethodPost, "/api/admin/members/sync-checkins", nil, cookies, csrf)
	if recSync.Code != http.StatusOK {
		t.Fatalf("sync-checkins failed: %d (%s)", recSync.Code, recSync.Body.String())
	}
	var syncRes struct {
		model.TacticalData
		SyncedCount int `json:"syncedCount"`
	}
	_ = json.Unmarshal(recSync.Body.Bytes(), &syncRes)
	if syncRes.SyncedCount != 2 {
		t.Fatalf("expected syncedCount=2, got %d", syncRes.SyncedCount)
	}

	// 4. 一時ゲストの追加・レベル変更・削除ができること
	recAddGuest := doJSONReq(srv, http.MethodPost, "/api/admin/members", map[string]any{"names": []string{"ゲストA", "ゲストB"}, "level": 5}, cookies, csrf)
	if recAddGuest.Code != http.StatusOK {
		t.Fatalf("add guest failed: %d", recAddGuest.Code)
	}
	_ = json.Unmarshal(recAddGuest.Body.Bytes(), &state)
	var guestAID, guestBID string
	for _, p := range state.Players {
		if p.Name == "ゲストA" {
			guestAID = p.ID
		} else if p.Name == "ゲストB" {
			guestBID = p.ID
		}
	}
	if guestAID == "" || guestBID == "" {
		t.Fatalf("expected guests to be added, got %+v", state.Players)
	}
	recGuestLv := doJSONReq(srv, http.MethodPut, "/api/admin/members/"+guestAID, map[string]any{"level": 7}, cookies, csrf)
	if recGuestLv.Code != http.StatusOK {
		t.Fatalf("guest level update failed: %d", recGuestLv.Code)
	}
	recGuestDel := doJSONReq(srv, http.MethodDelete, "/api/admin/members/"+guestBID, nil, cookies, csrf)
	if recGuestDel.Code != http.StatusOK {
		t.Fatalf("guest delete failed: %d", recGuestDel.Code)
	}

	// 5. base 未保存部員 b-2 を active=true にして auto-assign → base 最新レベルで均等振り分けされること
	recUpdB2 := doJSONReq(srv, http.MethodPut, "/api/admin/members/b-2", map[string]any{"active": true}, cookies, csrf)
	if recUpdB2.Code != http.StatusOK {
		t.Fatalf("activate b-2 failed: %d (%s)", recUpdB2.Code, recUpdB2.Body.String())
	}
	recAssign := doJSONReq(srv, http.MethodPost, "/api/admin/teams/auto-assign", nil, cookies, csrf)
	if recAssign.Code != http.StatusOK {
		t.Fatalf("auto-assign failed: %d (%s)", recAssign.Code, recAssign.Body.String())
	}
	_ = json.Unmarshal(recAssign.Body.Bytes(), &state)
	teamCounts := map[string]int{}
	for _, p := range state.Players {
		if p.Active {
			if p.TeamID == "" {
				t.Fatalf("active player %s was not assigned", p.Name)
			}
			teamCounts[p.TeamID]++
		}
	}
	if teamCounts["team_red"] != 2 || teamCounts["team_yellow"] != 2 {
		t.Fatalf("expected balanced 2-2 split across 4 active players, got %+v", teamCounts)
	}

	// 6. GET /api/admin/members/{id}/detail が詳細情報を返し、存在しないIDは 404 になること
	recDetail := doJSONReq(srv, http.MethodGet, "/api/admin/members/b-1/detail", nil, cookies, nil)
	if recDetail.Code != http.StatusOK {
		t.Fatalf("member detail failed: %d (%s)", recDetail.Code, recDetail.Body.String())
	}
	var detail baseclient.MemberDetail
	_ = json.Unmarshal(recDetail.Body.Bytes(), &detail)
	if detail.EmployeeNumber != "EMP001" || !detail.TodayCheckedIn || detail.AttendanceStats == nil {
		t.Fatalf("unexpected detail: %+v", detail)
	}
	recDetail404 := doJSONReq(srv, http.MethodGet, "/api/admin/members/unknown-id/detail", nil, cookies, nil)
	if recDetail404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown member detail, got %d", recDetail404.Code)
	}

	// 7. 公開 API /api/state には未参加0pt部員 (b-3: 未参加花子) や level/role/employee_number/attendance_stats/pointRules が一切含まれないこと＋ETag 304
	recPub := doJSONReq(srv, http.MethodGet, "/api/state", nil, nil, nil)
	if recPub.Code != http.StatusOK {
		t.Fatalf("public state failed: %d", recPub.Code)
	}
	pubBody := recPub.Body.String()
	for _, forbidden := range []string{`"level"`, `"pointRules"`, `"role"`, `"employee_number"`, `"attendance_stats"`, "未参加花子"} {
		if strings.Contains(pubBody, forbidden) {
			t.Fatalf("public state leaked %q: %s", forbidden, pubBody)
		}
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

func TestOneTimeSSOFlow(t *testing.T) {
	srv, _, bc := setupTestServer()

	// 1. /api/auth/sso/start で state Cookie と base への 302 が返ること
	reqStart := httptest.NewRequest(http.MethodGet, "/api/auth/sso/start", nil)
	recStart := httptest.NewRecorder()
	srv.ServeHTTP(recStart, reqStart)
	if recStart.Code != http.StatusFound {
		t.Fatalf("sso start: expected 302, got %d", recStart.Code)
	}
	loc := recStart.Header().Get("Location")
	parsedLoc, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("invalid redirect location %q: %v", loc, err)
	}
	if parsedLoc.Host != "base.chubu-airsoft-club.app" || parsedLoc.Query().Get("sso") != "teaming" {
		t.Fatalf("unexpected sso redirect location: %q", loc)
	}
	state := parsedLoc.Query().Get("state")
	if len(state) < 16 {
		t.Fatalf("expected non-empty state, got %q", state)
	}
	startCookies := recStart.Result().Cookies()
	if len(startCookies) == 0 || !startCookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly sso_state cookie, got %+v", startCookies)
	}

	// 2. 正常コード + 一致 state Cookie で /admin に 302 しセッション Cookie が発行されること
	bc.SSOCodes["valid-code-1"] = struct {
		MemberID string
		Target   string
		State    string
	}{MemberID: "admin-1", Target: "teaming", State: state}

	reqCB := httptest.NewRequest(http.MethodGet, "/api/auth/sso/callback?code=valid-code-1&state="+state, nil)
	reqCB.AddCookie(startCookies[0])
	recCB := httptest.NewRecorder()
	srv.ServeHTTP(recCB, reqCB)
	if recCB.Code != http.StatusFound || recCB.Header().Get("Location") != "/admin" {
		t.Fatalf("sso callback valid: expected 302 /admin, got %d loc=%q", recCB.Code, recCB.Header().Get("Location"))
	}

	var sessionCookie *http.Cookie
	for _, c := range recCB.Result().Cookies() {
		if c.Name == "session_token" && c.Value != "" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatalf("expected session_token cookie after sso callback, got %+v", recCB.Result().Cookies())
	}

	recMe := doJSONReq(srv, http.MethodGet, "/api/auth/me", nil, []*http.Cookie{sessionCookie}, nil)
	if recMe.Code != http.StatusOK {
		t.Fatalf("expected /api/auth/me 200 after SSO, got %d", recMe.Code)
	}

	// 3. 同一コードの2回目リプレイは失敗すること
	reqReplay := httptest.NewRequest(http.MethodGet, "/api/auth/sso/callback?code=valid-code-1&state="+state, nil)
	reqReplay.AddCookie(startCookies[0])
	recReplay := httptest.NewRecorder()
	srv.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusFound || recReplay.Header().Get("Location") != "/admin?sso_error=1" {
		t.Fatalf("sso replay: expected 302 /admin?sso_error=1, got %d loc=%q", recReplay.Code, recReplay.Header().Get("Location"))
	}

	// 4. state 不一致（Login CSRF）と非管理者は拒否されること
	bc.SSOCodes["csrf-code"] = struct {
		MemberID string
		Target   string
		State    string
	}{MemberID: "admin-1", Target: "teaming", State: state}
	reqCSRF := httptest.NewRequest(http.MethodGet, "/api/auth/sso/callback?code=csrf-code&state=wrong-state", nil)
	reqCSRF.AddCookie(startCookies[0])
	recCSRF := httptest.NewRecorder()
	srv.ServeHTTP(recCSRF, reqCSRF)
	if recCSRF.Header().Get("Location") != "/admin?sso_error=1" {
		t.Fatalf("sso csrf: expected /admin?sso_error=1, got %q", recCSRF.Header().Get("Location"))
	}

	bc.Members = append(bc.Members, baseclient.Member{ID: "reg-sso", Name: "一般", EmployeeNumber: "R1", Role: "regular"})
	bc.SSOCodes["reg-code"] = struct {
		MemberID string
		Target   string
		State    string
	}{MemberID: "reg-sso", Target: "teaming", State: state}
	reqReg := httptest.NewRequest(http.MethodGet, "/api/auth/sso/callback?code=reg-code&state="+state, nil)
	reqReg.AddCookie(startCookies[0])
	recReg := httptest.NewRecorder()
	srv.ServeHTTP(recReg, reqReg)
	if recReg.Header().Get("Location") != "/admin?sso_error=1" {
		t.Fatalf("sso non-admin: expected /admin?sso_error=1, got %q", recReg.Header().Get("Location"))
	}
}
