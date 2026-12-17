package store

import (
	"context"
	"fmt"
	"time"

	"cloud.google.com/go/firestore"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
)

const teamingSessionsCollection = "teaming_sessions"

// FirestoreStore は Google Cloud Firestore を永続化先とするストアです（sabage/mainData と teaming_sessions のみを操作）
type FirestoreStore struct {
	client *firestore.Client
}

// NewFirestoreStore は指定されたプロジェクトの Firestore クライアントを初期化します
func NewFirestoreStore(ctx context.Context, projectID string) (*FirestoreStore, error) {
	client, err := firestore.NewClient(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("Firestore クライアントの初期化に失敗しました: %w", err)
	}
	return &FirestoreStore{client: client}, nil
}

func (s *FirestoreStore) Close() error {
	return s.client.Close()
}

func (s *FirestoreStore) mainDocRef() *firestore.DocumentRef {
	return s.client.Collection("sabage").Doc("mainData")
}

func (s *FirestoreStore) CreateSession(ctx context.Context, admin model.AdminMember) (model.Session, error) {
	sess, err := newSessionModel(admin)
	if err != nil {
		return model.Session{}, err
	}
	if _, err := s.client.Collection(teamingSessionsCollection).Doc(sess.Token).Set(ctx, sess); err != nil {
		return model.Session{}, fmt.Errorf("セッションの保存に失敗しました: %w", err)
	}
	return sess, nil
}

func (s *FirestoreStore) GetSession(ctx context.Context, token string) (model.Session, bool) {
	doc, err := s.client.Collection(teamingSessionsCollection).Doc(token).Get(ctx)
	if err != nil {
		return model.Session{}, false
	}

	var sess model.Session
	if err := doc.DataTo(&sess); err != nil {
		return model.Session{}, false
	}
	if time.Now().After(sess.ExpiresAt) {
		_ = s.DeleteSession(ctx, token)
		return model.Session{}, false
	}
	return sess, true
}

func (s *FirestoreStore) DeleteSession(ctx context.Context, token string) error {
	_, err := s.client.Collection(teamingSessionsCollection).Doc(token).Delete(ctx)
	return err
}

func (s *FirestoreStore) GetState(ctx context.Context) (model.TacticalData, error) {
	snap, err := s.mainDocRef().Get(ctx)
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return mapToTacticalData(nil), nil
		}
		return model.TacticalData{}, fmt.Errorf("状態の取得に失敗しました: %w", err)
	}
	if !snap.Exists() {
		return mapToTacticalData(nil), nil
	}
	return mapToTacticalData(snap.Data()), nil
}

func (s *FirestoreStore) MutateState(ctx context.Context, fn func(*model.TacticalData) error) (model.TacticalData, error) {
	docRef := s.mainDocRef()
	var result model.TacticalData

	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		snap, err := tx.Get(docRef)
		if err != nil && status.Code(err) != codes.NotFound {
			return fmt.Errorf("トランザクション読取に失敗しました: %w", err)
		}

		var raw map[string]any
		if snap != nil && snap.Exists() {
			raw = snap.Data()
		}
		current := mapToTacticalData(raw)

		if err := fn(&current); err != nil {
			return err
		}

		payload := prepareStateForSave(&current)
		if err := tx.Set(docRef, payload); err != nil {
			return fmt.Errorf("トランザクション保存に失敗しました: %w", err)
		}
		result = current
		return nil
	})
	if err != nil {
		return model.TacticalData{}, err
	}
	return result, nil
}
