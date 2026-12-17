package baseclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"google.golang.org/api/idtoken"
)

const (
	defaultBaseAppURL = "https://base.chubu-airsoft-club.app"
	defaultCacheTTL   = 30 * time.Second
)

var (
	ErrUnauthorized      = errors.New("unauthorized")
	ErrForbidden         = errors.New("forbidden")
	ErrPasswordChangeReq = errors.New("password change required")
	ErrNotFound          = errors.New("not found")
	ErrBaseUnavailable   = errors.New("base api unavailable")
)

// AttendanceStats は base から取得する出席率統計です
type AttendanceStats struct {
	Year                int     `json:"year"`
	TermStart           string  `json:"term_start"`
	TermEnd             string  `json:"term_end"`
	AnnualTotalEvents   int     `json:"annual_total_events"`
	AnnualAttendedCount int     `json:"annual_attended_count"`
	AnnualRate          float64 `json:"annual_rate"`
	TotalEvents         int     `json:"total_events"`
	TotalAttendedCount  int     `json:"total_attended_count"`
	TotalRate           float64 `json:"total_rate"`
}

// Member は base の /api/v1/external/members が返す部員情報です
type Member struct {
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	EmployeeNumber  string           `json:"employee_number"`
	Role            string           `json:"role"`
	Level           int              `json:"level"`
	AttendanceStats *AttendanceStats `json:"attendance_stats,omitempty"`
	CreatedAt       time.Time        `json:"created_at"`
}

// MemberDetail は base の /api/v1/external/members/{id} が返す部員詳細です
type MemberDetail struct {
	Member
	TodayCheckedIn  bool       `json:"today_checked_in"`
	TodayScannedAt  *time.Time `json:"today_scanned_at,omitempty"`
	TodayEventTitle string     `json:"today_event_title,omitempty"`
}

// CheckInMember は base の /api/v1/external/checkins?date=today が返す当日QR出席者です
type CheckInMember struct {
	Member
	EventID    string    `json:"event_id"`
	EventTitle string    `json:"event_title"`
	EventDate  time.Time `json:"event_date"`
	ScannedAt  time.Time `json:"scanned_at"`
}

// AdminIdentity は base の内部認証APIが返す管理者本人情報です
type AdminIdentity struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	EmployeeNumber string `json:"employee_number"`
	Role           string `json:"role"`
}

// Client は base アプリとの HTTP API 通信を抽象化するインターフェースです
type Client interface {
	GetMembers(ctx context.Context, forceRefresh bool) ([]Member, error)
	GetMemberDetail(ctx context.Context, id string) (MemberDetail, error)
	GetTodayCheckIns(ctx context.Context, forceRefresh bool) ([]CheckInMember, error)
	VerifyAdmin(ctx context.Context, identifier, password string) (AdminIdentity, error)
	ExchangeSSOCode(ctx context.Context, code, target, state string) (AdminIdentity, error)
}

// HTTPClient は Cloud Run OIDC ID トークン認証（またはローカルシークレット）を用いて base API を呼び出すクライアントです
type HTTPClient struct {
	baseURL    string
	audience   string
	httpClient *http.Client
	secret     string
	cacheTTL   time.Duration

	tsOnce sync.Once
	ts     oauth2.TokenSource
	tsErr  error

	cacheMu          sync.RWMutex
	cachedMembers    []Member
	membersFetchedAt time.Time
	cachedCheckIns   []CheckInMember
	checkInsFetchedAt time.Time
}

// NewHTTPClient は環境変数から base API クライアントを初期化します
func NewHTTPClient() *HTTPClient {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("BASE_APP_URL")), "/")
	if baseURL == "" {
		baseURL = defaultBaseAppURL
	}
	audience := strings.TrimSpace(os.Getenv("BASE_SERVICE_AUTH_AUDIENCE"))
	if audience == "" {
		audience = baseURL
	}
	secret := ""
	if os.Getenv("K_SERVICE") == "" {
		secret = strings.TrimSpace(os.Getenv("INTERNAL_API_SECRET"))
	}
	return &HTTPClient{
		baseURL:    baseURL,
		audience:   audience,
		httpClient: &http.Client{Timeout: 8 * time.Second},
		secret:     secret,
		cacheTTL:   defaultCacheTTL,
	}
}

func (c *HTTPClient) getTokenSource(ctx context.Context) (oauth2.TokenSource, error) {
	c.tsOnce.Do(func() {
		c.ts, c.tsErr = idtoken.NewTokenSource(ctx, c.audience)
	})
	return c.ts, c.tsErr
}

func (c *HTTPClient) attachAuthHeader(ctx context.Context, req *http.Request) error {
	if c.secret != "" {
		req.Header.Set("X-Internal-Secret", c.secret)
		return nil
	}
	ts, err := c.getTokenSource(ctx)
	if err != nil {
		return fmt.Errorf("%w: OIDCトークンソース初期化失敗: %v", ErrBaseUnavailable, err)
	}
	tok, err := ts.Token()
	if err != nil {
		return fmt.Errorf("%w: OIDCトークン取得失敗: %v", ErrBaseUnavailable, err)
	}
	req.Header.Set("X-Service-Authorization", "Bearer "+tok.AccessToken)
	return nil
}

func (c *HTTPClient) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := c.attachAuthHeader(ctx, req); err != nil {
		return err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBaseUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("%w: レスポンス読取失敗: %v", ErrBaseUnavailable, err)
	}

	if resp.StatusCode >= 400 {
		var errPayload struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		_ = json.Unmarshal(respBytes, &errPayload)
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return ErrUnauthorized
		case http.StatusForbidden:
			if errPayload.Code == "PASSWORD_CHANGE_REQUIRED" {
				return ErrPasswordChangeReq
			}
			return ErrForbidden
		case http.StatusNotFound:
			return ErrNotFound
		default:
			return fmt.Errorf("%w: HTTP %d (%s)", ErrBaseUnavailable, resp.StatusCode, errPayload.Error)
		}
	}

	if out != nil {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("%w: JSONデコード失敗: %v", ErrBaseUnavailable, err)
		}
	}
	return nil
}

func (c *HTTPClient) GetMembers(ctx context.Context, forceRefresh bool) ([]Member, error) {
	if !forceRefresh {
		c.cacheMu.RLock()
		if len(c.cachedMembers) > 0 && time.Since(c.membersFetchedAt) < c.cacheTTL {
			cp := append([]Member(nil), c.cachedMembers...)
			c.cacheMu.RUnlock()
			return cp, nil
		}
		c.cacheMu.RUnlock()
	}

	var list []Member
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/external/members", nil, &list); err != nil {
		return nil, err
	}
	c.cacheMu.Lock()
	c.cachedMembers = append([]Member(nil), list...)
	c.membersFetchedAt = time.Now()
	c.cacheMu.Unlock()
	return list, nil
}

func (c *HTTPClient) GetMemberDetail(ctx context.Context, id string) (MemberDetail, error) {
	var detail MemberDetail
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/external/members/"+id, nil, &detail); err != nil {
		return MemberDetail{}, err
	}
	return detail, nil
}

func (c *HTTPClient) GetTodayCheckIns(ctx context.Context, forceRefresh bool) ([]CheckInMember, error) {
	if !forceRefresh {
		c.cacheMu.RLock()
		if c.cachedCheckIns != nil && time.Since(c.checkInsFetchedAt) < c.cacheTTL {
			cp := append([]CheckInMember(nil), c.cachedCheckIns...)
			c.cacheMu.RUnlock()
			return cp, nil
		}
		c.cacheMu.RUnlock()
	}

	var list []CheckInMember
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/external/checkins?date=today", nil, &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []CheckInMember{}
	}
	c.cacheMu.Lock()
	c.cachedCheckIns = append([]CheckInMember(nil), list...)
	c.checkInsFetchedAt = time.Now()
	c.cacheMu.Unlock()
	return list, nil
}

func (c *HTTPClient) VerifyAdmin(ctx context.Context, identifier, password string) (AdminIdentity, error) {
	var res struct {
		Member AdminIdentity `json:"member"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/internal/auth/verify-admin", map[string]string{
		"identifier": identifier,
		"password":   password,
	}, &res)
	if err != nil {
		return AdminIdentity{}, err
	}
	return res.Member, nil
}

func (c *HTTPClient) ExchangeSSOCode(ctx context.Context, code, target, state string) (AdminIdentity, error) {
	var res struct {
		Member AdminIdentity `json:"member"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/internal/auth/sso-exchange", map[string]string{
		"code":   code,
		"target": target,
		"state":  state,
	}, &res)
	if err != nil {
		return AdminIdentity{}, err
	}
	return res.Member, nil
}

// MockClient はローカル単体起動・テスト用のインメモリ baseclient 実装です
type MockClient struct {
	mu           sync.RWMutex
	Members      []Member
	TodayCheckIn map[string]CheckInMember
	AdminPass    string
	SSOCodes     map[string]struct {
		MemberID string
		Target   string
		State    string
	}
}

// NewMockClient はデフォルトの管理者・ダミー部員を持つ MockClient を返します
func NewMockClient() *MockClient {
	initPass := strings.TrimSpace(os.Getenv("INITIAL_ADMIN_PASSWORD"))
	if initPass == "" {
		initPass = "cac-admin-2026"
	}
	now := time.Now()
	return &MockClient{
		AdminPass: initPass,
		Members: []Member{
			{ID: "admin-1", Name: "管理者", EmployeeNumber: "ADMIN", Role: "admin", Level: 5, CreatedAt: now},
		},
		TodayCheckIn: make(map[string]CheckInMember),
		SSOCodes: make(map[string]struct {
			MemberID string
			Target   string
			State    string
		}),
	}
}

func (m *MockClient) GetMembers(_ context.Context, _ bool) ([]Member, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Member(nil), m.Members...), nil
}

func (m *MockClient) GetMemberDetail(_ context.Context, id string) (MemberDetail, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, mem := range m.Members {
		if mem.ID == id {
			detail := MemberDetail{Member: mem}
			if chk, ok := m.TodayCheckIn[id]; ok {
				scanned := chk.ScannedAt
				detail.TodayCheckedIn = true
				detail.TodayScannedAt = &scanned
				detail.TodayEventTitle = chk.EventTitle
			}
			return detail, nil
		}
	}
	return MemberDetail{}, ErrNotFound
}

func (m *MockClient) GetTodayCheckIns(_ context.Context, _ bool) ([]CheckInMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]CheckInMember, 0, len(m.TodayCheckIn))
	for _, chk := range m.TodayCheckIn {
		out = append(out, chk)
	}
	return out, nil
}

func (m *MockClient) VerifyAdmin(_ context.Context, identifier, password string) (AdminIdentity, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	clean := strings.TrimSpace(identifier)
	for _, mem := range m.Members {
		if (mem.EmployeeNumber != "" && strings.EqualFold(mem.EmployeeNumber, clean)) || strings.EqualFold(mem.Name, clean) {
			if password != m.AdminPass {
				return AdminIdentity{}, ErrUnauthorized
			}
			if mem.Role != "admin" {
				return AdminIdentity{}, ErrForbidden
			}
			return AdminIdentity{
				ID:             mem.ID,
				Name:           mem.Name,
				EmployeeNumber: mem.EmployeeNumber,
				Role:           mem.Role,
			}, nil
		}
	}
	return AdminIdentity{}, ErrUnauthorized
}

func (m *MockClient) ExchangeSSOCode(_ context.Context, code, target, state string) (AdminIdentity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.SSOCodes[code]
	if !ok {
		return AdminIdentity{}, ErrUnauthorized
	}
	delete(m.SSOCodes, code)
	if entry.Target != target || entry.State != state {
		return AdminIdentity{}, ErrUnauthorized
	}
	for _, mem := range m.Members {
		if mem.ID == entry.MemberID {
			if mem.Role != "admin" {
				return AdminIdentity{}, ErrForbidden
			}
			return AdminIdentity{
				ID:             mem.ID,
				Name:           mem.Name,
				EmployeeNumber: mem.EmployeeNumber,
				Role:           mem.Role,
			}, nil
		}
	}
	return AdminIdentity{}, ErrUnauthorized
}
