package store

import (
	"context"
	"crypto/subtle"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
)

// MemoryStore はローカル開発および単体テスト用のインメモリストアです
type MemoryStore struct {
	mu       sync.Mutex
	members  map[string]model.AdminMember
	sessions map[string]model.Session
	ssoCodes map[string]model.SSOCode
	state    model.TacticalData
}

// NewMemoryStore は初期管理者と初期状態を持つ MemoryStore を生成します
func NewMemoryStore() *MemoryStore {
	initPass := strings.TrimSpace(os.Getenv("INITIAL_ADMIN_PASSWORD"))
	if initPass == "" {
		initPass = "cac-admin-2026"
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(initPass), bcrypt.MinCost)

	admin := model.AdminMember{
		ID:             "admin-1",
		Name:           "管理者",
		EmployeeNumber: "ADMIN",
		Role:           model.RoleAdmin,
		PasswordHash:   string(hash),
	}

	return &MemoryStore{
		members: map[string]model.AdminMember{
			admin.ID: admin,
		},
		sessions: make(map[string]model.Session),
		ssoCodes: make(map[string]model.SSOCode),
		state: model.TacticalData{
			Players:    []model.Player{},
			Teams:      model.DefaultTeams(),
			GlobalLogs: []model.LogEntry{},
			PointRules: model.DefaultPointRules(),
			GameRules:  []model.GameRule{},
			UpdatedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		},
	}
}

// SeedMember はテスト用にメンバーを追加・上書きします
func (s *MemoryStore) SeedMember(m model.AdminMember) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.members[m.ID] = m
}

// SeedSSOCode はテスト用にSSOコードを追加します
func (s *MemoryStore) SeedSSOCode(c model.SSOCode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ssoCodes[c.Code] = c
}

func (s *MemoryStore) ConsumeSSOCode(_ context.Context, code, expectedTarget, expectedState string) (model.AdminMember, model.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sso, ok := s.ssoCodes[code]
	if !ok {
		return model.AdminMember{}, model.Session{}, ErrUnauthorized
	}
	delete(s.ssoCodes, code)

	if sso.Target != expectedTarget ||
		len(sso.State) == 0 ||
		len(sso.State) != len(expectedState) ||
		subtle.ConstantTimeCompare([]byte(sso.State), []byte(expectedState)) != 1 ||
		time.Now().After(sso.ExpiresAt) {
		return model.AdminMember{}, model.Session{}, ErrUnauthorized
	}

	m, ok := s.members[sso.MemberID]
	if !ok || (m.DeletedAt != nil && !m.DeletedAt.IsZero()) {
		return model.AdminMember{}, model.Session{}, ErrUnauthorized
	}
	if m.Role != model.RoleAdmin {
		return model.AdminMember{}, model.Session{}, ErrForbidden
	}
	if m.MustChangePassword {
		return model.AdminMember{}, model.Session{}, ErrPasswordChangeReq
	}

	sess, err := newSessionModel(m.ID, m.Role)
	if err != nil {
		return model.AdminMember{}, model.Session{}, err
	}
	s.sessions[sess.Token] = sess
	return m, sess, nil
}

func (s *MemoryStore) AuthenticateAdmin(_ context.Context, identifier, password string) (model.AdminMember, model.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	list := make([]model.AdminMember, 0, len(s.members))
	for _, m := range s.members {
		list = append(list, m)
	}
	m, err := authenticateMembersList(list, identifier, password)
	if err != nil {
		return model.AdminMember{}, model.Session{}, err
	}
	sess, err := newSessionModel(m.ID, m.Role)
	if err != nil {
		return model.AdminMember{}, model.Session{}, err
	}
	s.sessions[sess.Token] = sess
	return m, sess, nil
}

func (s *MemoryStore) GetAdminBySession(_ context.Context, token string) (model.AdminMember, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[token]
	if !ok {
		return model.AdminMember{}, false
	}
	if time.Now().After(sess.ExpiresAt) {
		delete(s.sessions, token)
		return model.AdminMember{}, false
	}
	m, ok := s.members[sess.MemberID]
	if !ok || (m.DeletedAt != nil && !m.DeletedAt.IsZero()) || m.Role != model.RoleAdmin || m.MustChangePassword {
		return model.AdminMember{}, false
	}
	return m, true
}

func (s *MemoryStore) DeleteSession(_ context.Context, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, token)
	return nil
}

func (s *MemoryStore) GetState(_ context.Context) (model.TacticalData, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneTacticalData(s.state), nil
}

func (s *MemoryStore) MutateState(_ context.Context, fn func(*model.TacticalData) error) (model.TacticalData, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	working := cloneTacticalData(s.state)
	if err := fn(&working); err != nil {
		return model.TacticalData{}, err
	}
	prepareStateForSave(&working)
	s.state = cloneTacticalData(working)
	return working, nil
}

func (s *MemoryStore) Close() error {
	return nil
}

func cloneTacticalData(d model.TacticalData) model.TacticalData {
	d.NormalizeSlices()
	cp := model.TacticalData{
		Players:    append([]model.Player(nil), d.Players...),
		Teams:      append([]model.Team(nil), d.Teams...),
		GlobalLogs: append([]model.LogEntry(nil), d.GlobalLogs...),
		PointRules: append([]model.PointRule(nil), d.PointRules...),
		GameRules:  append([]model.GameRule(nil), d.GameRules...),
		UpdatedAt:  d.UpdatedAt,
	}
	cp.NormalizeSlices()
	return cp
}
