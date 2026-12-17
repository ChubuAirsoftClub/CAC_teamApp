package store

import (
	"context"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
)

// Store はデータ永続化・認証セッション管理の抽象インターフェースです
type Store interface {
	AuthenticateAdmin(ctx context.Context, identifier, password string) (model.AdminMember, model.Session, error)
	ConsumeSSOCode(ctx context.Context, code, expectedTarget, expectedState string) (model.AdminMember, model.Session, error)
	GetAdminBySession(ctx context.Context, token string) (model.AdminMember, bool)
	DeleteSession(ctx context.Context, token string) error
	GetState(ctx context.Context) (model.TacticalData, error)
	MutateState(ctx context.Context, fn func(*model.TacticalData) error) (model.TacticalData, error)
	Close() error
}
