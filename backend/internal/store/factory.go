package store

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// InitStore は環境変数に応じて FirestoreStore または MemoryStore を初期化します
func InitStore(ctx context.Context) (Store, error) {
	projectID := strings.TrimSpace(os.Getenv("FIRESTORE_PROJECT_ID"))
	if projectID == "" {
		projectID = strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_PROJECT"))
	}

	if projectID != "" {
		slog.Info("Google Cloud Firestore ストアを初期化します", "project_id", projectID)
		fsStore, err := NewFirestoreStore(ctx, projectID)
		if err != nil {
			slog.Error("Firestore 接続に失敗しました", "error", err)
			return nil, err
		}
		slog.Info("Firestore ストアを初期化しました")
		return fsStore, nil
	}

	if kService := os.Getenv("K_SERVICE"); kService != "" {
		return nil, fmt.Errorf("Cloud Run 環境 (K_SERVICE=%s) で GOOGLE_CLOUD_PROJECT または FIRESTORE_PROJECT_ID が設定されていません", kService)
	}

	slog.Info("GCP プロジェクトID未設定のためインメモリストアで起動します")
	return NewMemoryStore(), nil
}
