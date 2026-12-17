package store

import (
	"context"
	"sync"
	"time"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
)

// MemoryStore はローカル開発および単体テスト用のインメモリストアです
type MemoryStore struct {
	mu       sync.Mutex
	sessions map[string]model.Session
	state    model.TacticalData
}

// NewMemoryStore は初期状態を持つ MemoryStore を生成します
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		sessions: make(map[string]model.Session),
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

func (s *MemoryStore) CreateSession(_ context.Context, admin model.AdminMember) (model.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, err := newSessionModel(admin)
	if err != nil {
		return model.Session{}, err
	}
	s.sessions[sess.Token] = sess
	return sess, nil
}

func (s *MemoryStore) GetSession(_ context.Context, token string) (model.Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[token]
	if !ok {
		return model.Session{}, false
	}
	if time.Now().After(sess.ExpiresAt) {
		delete(s.sessions, token)
		return model.Session{}, false
	}
	return sess, true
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
