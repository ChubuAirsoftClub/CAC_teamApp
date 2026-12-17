# CAC TACTICAL HUB (TeamingChubuAirsoftClubApp)

中部サバイバルゲーム部（Chubu Airsoft Club, CAC）のチーム分け・ポイント集計・ゲームルール閲覧システムです。
`base.chubu-airsoft-club.app` と同一の Google Cloud プロジェクト（`manage-sys-chubu-airsoft-club`）上の Cloud Run と Cloud Firestore を利用して動作します。

## 構成

```
TeamingChubuAirsoftClubApp/
├── backend/                  # Go バックエンド (標準ライブラリ net/http)
│   ├── cmd/server/main.go   # サーバーエントリポイント (静的ファイル配信 + API)
│   └── internal/
│       ├── handler/         # API ハンドラ・Default-Deny 認証ミドルウェア
│       ├── middleware/      # CORS / CSP / CSRF / レート制限 / ログ
│       ├── model/           # ドメインモデル
│       └── store/           # 永続化ストア (Memory / Firestore)
├── static/                   # フロントエンド静的ファイル (index.html / admin.html)
├── Dockerfile                # Cloud Run 本番用マルチステージビルド
├── firestore.rules           # Default-Deny Firestore セキュリティルール
├── Makefile                  # 開発・テスト・ビルドコマンド
└── .github/workflows/deploy.yml # GitHub Actions CI/CD (Cloud Run 自動デプロイ)
```

## ローカル起動・検証

```bash
# 静的解析・テスト・ビルド
make check

# ローカルサーバー起動 (MemoryStore 使用、初期管理者: ADMIN / cac-admin-2026)
make dev

# Docker ビルド＆起動
make build-docker
make run-docker
```

## Google Cloud デプロイ

`main` ブランチへの push 時に `.github/workflows/deploy.yml` が Workload Identity Federation 経由で Artifact Registry へのプッシュおよび Cloud Run（`teaming-chubu-airsoft-app` / `asia-northeast1`）へのデプロイを自動実行します。
