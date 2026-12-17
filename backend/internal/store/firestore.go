package store

import (
	"context"
	"crypto/subtle"
	"fmt"
	"time"

	"cloud.google.com/go/firestore"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
)

// FirestoreStore は Google Cloud Firestore を永続化先とするストアです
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

func (s *FirestoreStore) AuthenticateAdmin(ctx context.Context, identifier, password string) (model.AdminMember, model.Session, error) {
	iter := s.client.Collection("members").Documents(ctx)
	defer iter.Stop()

	members := make([]model.AdminMember, 0)
	for {
		doc, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return model.AdminMember{}, model.Session{}, fmt.Errorf("部員情報の取得に失敗しました: %w", err)
		}
		members = append(members, mapToAdminMember(doc.Data(), doc.Ref.ID))
	}

	m, err := authenticateMembersList(members, identifier, password)
	if err != nil {
		return model.AdminMember{}, model.Session{}, err
	}

	sess, err := newSessionModel(m.ID, m.Role)
	if err != nil {
		return model.AdminMember{}, model.Session{}, err
	}
	if _, err := s.client.Collection("sessions").Doc(sess.Token).Set(ctx, sess); err != nil {
		return model.AdminMember{}, model.Session{}, fmt.Errorf("セッションの保存に失敗しました: %w", err)
	}
	return m, sess, nil
}

func (s *FirestoreStore) GetAdminBySession(ctx context.Context, token string) (model.AdminMember, bool) {
	doc, err := s.client.Collection("sessions").Doc(token).Get(ctx)
	if err != nil {
		return model.AdminMember{}, false
	}

	var sess model.Session
	if err := doc.DataTo(&sess); err != nil {
		return model.AdminMember{}, false
	}
	if time.Now().After(sess.ExpiresAt) {
		_ = s.DeleteSession(ctx, token)
		return model.AdminMember{}, false
	}

	mDoc, err := s.client.Collection("members").Doc(sess.MemberID).Get(ctx)
	if err != nil || !mDoc.Exists() {
		return model.AdminMember{}, false
	}
	m := mapToAdminMember(mDoc.Data(), mDoc.Ref.ID)
	if (m.DeletedAt != nil && !m.DeletedAt.IsZero()) || m.Role != model.RoleAdmin || m.MustChangePassword {
		return model.AdminMember{}, false
	}
	return m, true
}

func (s *FirestoreStore) DeleteSession(ctx context.Context, token string) error {
	_, err := s.client.Collection("sessions").Doc(token).Delete(ctx)
	return err
}

func (s *FirestoreStore) ConsumeSSOCode(ctx context.Context, code, expectedTarget, expectedState string) (model.AdminMember, model.Session, error) {
	if code == "" || expectedState == "" {
		return model.AdminMember{}, model.Session{}, ErrUnauthorized
	}
	codeRef := s.client.Collection("sso_codes").Doc(code)
	var sso model.SSOCode

	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		snap, err := tx.Get(codeRef)
		if err != nil {
			if status.Code(err) == codes.NotFound {
				return ErrUnauthorized
			}
			return fmt.Errorf("SSOコードの取得に失敗しました: %w", err)
		}
		if !snap.Exists() {
			return ErrUnauthorized
		}
		if err := snap.DataTo(&sso); err != nil {
			_ = tx.Delete(codeRef)
			return ErrUnauthorized
		}
		// 1回限りの消費を保証するため検証成否に関わらず即時削除する
		if err := tx.Delete(codeRef); err != nil {
			return fmt.Errorf("SSOコードの削除に失敗しました: %w", err)
		}
		return nil
	})
	if err != nil {
		return model.AdminMember{}, model.Session{}, err
	}

	if sso.Target != expectedTarget ||
		len(sso.State) == 0 ||
		len(sso.State) != len(expectedState) ||
		subtle.ConstantTimeCompare([]byte(sso.State), []byte(expectedState)) != 1 ||
		time.Now().After(sso.ExpiresAt) {
		return model.AdminMember{}, model.Session{}, ErrUnauthorized
	}

	mDoc, err := s.client.Collection("members").Doc(sso.MemberID).Get(ctx)
	if err != nil || !mDoc.Exists() {
		return model.AdminMember{}, model.Session{}, ErrUnauthorized
	}
	m := mapToAdminMember(mDoc.Data(), mDoc.Ref.ID)
	if m.DeletedAt != nil && !m.DeletedAt.IsZero() {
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
	if _, err := s.client.Collection("sessions").Doc(sess.Token).Set(ctx, sess); err != nil {
		return model.AdminMember{}, model.Session{}, fmt.Errorf("セッションの保存に失敗しました: %w", err)
	}
	return m, sess, nil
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
