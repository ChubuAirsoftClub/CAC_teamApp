package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/baseclient"
	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/handler"
	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/middleware"
	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/store"
)

func resolveStaticDir() string {
	if envDir := os.Getenv("STATIC_DIR"); envDir != "" {
		return envDir
	}
	for _, candidate := range []string{"./static", "../static"} {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	return "./static"
}

func registerStaticRoutes(mux *http.ServeMux, staticDir string) {
	serveNoStore := func(file string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			http.ServeFile(w, r, filepath.Join(staticDir, file))
		}
	}
	serveAsset := func(file string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(staticDir, file))
		}
	}

	mux.HandleFunc("GET /{$}", serveNoStore("index.html"))
	mux.HandleFunc("GET /index.html", serveNoStore("index.html"))
	mux.HandleFunc("GET /admin", serveNoStore("admin.html"))
	mux.HandleFunc("GET /admin/", serveNoStore("admin.html"))
	mux.HandleFunc("GET /admin.html", serveNoStore("admin.html"))
	mux.HandleFunc("GET /style.css", serveAsset("style.css"))
	mux.HandleFunc("GET /index-script.js", serveAsset("index-script.js"))
	mux.HandleFunc("GET /script.js", serveAsset("script.js"))
	mux.HandleFunc("GET /logo.png", serveAsset("logo.png"))
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	initCtx, initCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer initCancel()

	appStore, err := store.InitStore(initCtx)
	if err != nil {
		slog.Error("データストアの初期化に失敗しました", "error", err)
		os.Exit(1)
	}
	defer func() { _ = appStore.Close() }()

	var bc baseclient.Client
	if os.Getenv("K_SERVICE") != "" || os.Getenv("FIRESTORE_PROJECT_ID") != "" || os.Getenv("BASE_APP_URL") != "" {
		bc = baseclient.NewHTTPClient()
	} else {
		slog.Info("ローカル開発モードのため MockBaseClient を使用します")
		bc = baseclient.NewMockClient()
	}

	apiHandler := handler.NewAPIHandler(appStore, bc)
	mux := http.NewServeMux()
	apiHandler.RegisterAPIRoutes(mux)

	staticDir := resolveStaticDir()
	slog.Info("静的ファイルを配信します", "dir", staticDir)
	registerStaticRoutes(mux, staticDir)

	var rootHandler http.Handler = apiHandler.RequireAdmin(mux)
	rootHandler = middleware.SecurityAndCORS(rootHandler)
	rootHandler = middleware.Logging(rootHandler)
	rootHandler = middleware.Recovery(rootHandler)

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           rootHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	stopCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		slog.Info("サーバーを起動します", "port", port)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("サーバーが異常終了しました", "error", err)
			os.Exit(1)
		}
	}()

	<-stopCtx.Done()
	slog.Info("グレースフルシャットダウンを開始します")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		slog.Error("シャットダウンがタイムアウトしました", "error", err)
	}
}
