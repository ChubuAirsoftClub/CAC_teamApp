package store

import (
	"context"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
)

// Store は teaming ドメインのデータ永続化・専用セッション管理の抽象インターフェースです
type Store interface {
	CreateSession(ctx context.Context, admin model.AdminMember) (model.Session, error)
	GetSession(ctx context.Context, token string) (model.Session, bool)
	DeleteSession(ctx context.Context, token string) error
	GetState(ctx context.Context) (model.TacticalData, error)
	MutateState(ctx context.Context, fn func(*model.TacticalData) error) (model.TacticalData, error)
	Close() error
}
