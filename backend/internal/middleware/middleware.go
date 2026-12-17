package middleware

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

var (
	rateLimitMu      sync.Mutex
	rateLimitBuckets = make(map[string][]time.Time)
)

func pruneExpiredTimestamps(times []time.Time, cutoff time.Time) []time.Time {
	valid := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	return valid
}

func allowRateLimit(bucketKey string, maxRequests int, now time.Time) bool {
	const window = time.Minute

	rateLimitMu.Lock()
	defer rateLimitMu.Unlock()

	cutoff := now.Add(-window)
	if len(rateLimitBuckets) >= 1000 {
		var oldestKey string
		var oldestTime time.Time
		for k, times := range rateLimitBuckets {
			valid := pruneExpiredTimestamps(times, cutoff)
			if len(valid) == 0 {
				delete(rateLimitBuckets, k)
			} else {
				rateLimitBuckets[k] = valid
				last := valid[len(valid)-1]
				if oldestKey == "" || last.Before(oldestTime) {
					oldestKey = k
					oldestTime = last
				}
			}
		}
		if len(rateLimitBuckets) >= 1000 && oldestKey != "" {
			delete(rateLimitBuckets, oldestKey)
		}
	}

	valid := pruneExpiredTimestamps(rateLimitBuckets[bucketKey], cutoff)
	if len(valid) >= maxRequests {
		rateLimitBuckets[bucketKey] = valid
		return false
	}
	rateLimitBuckets[bucketKey] = append(valid, now)
	return true
}

func trustForwardedHeader(remoteHost string) bool {
	if os.Getenv("K_SERVICE") != "" || os.Getenv("GOOGLE_CLOUD_PROJECT") != "" || os.Getenv("FIRESTORE_PROJECT_ID") != "" {
		return true
	}
	return remoteHost == "192.0.2.1" || remoteHost == "127.0.0.1" || remoteHost == "::1"
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		host = r.RemoteAddr
	}
	if trustForwardedHeader(host) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if comma := strings.LastIndex(xff, ","); comma != -1 {
				return strings.TrimSpace(xff[comma+1:])
			}
			return xff
		}
	}
	return host
}

func isCloudRunHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.HasSuffix(h, ".a.run.app") || strings.HasSuffix(h, ".asia-northeast1.run.app")
}

func isAllowedOrigin(origin, host string) bool {
	if origin == "" {
		return false
	}
	allowed := []string{
		"https://teaming.chubu-airsoft-club.app",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
	}
	if custom := strings.TrimSpace(os.Getenv("ALLOWED_ORIGIN")); custom != "" {
		allowed = append(allowed, custom)
	}
	if isCloudRunHost(host) && strings.EqualFold(origin, "https://"+host) {
		return true
	}
	for _, a := range allowed {
		if strings.EqualFold(origin, a) {
			return true
		}
	}
	return false
}

func isSecureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || os.Getenv("K_SERVICE") != ""
}

func setSecurityHeaders(w http.ResponseWriter, r *http.Request, origin string) {
	if isAllowedOrigin(origin, r.Host) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet, noimageindex")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if isSecureRequest(r) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; font-src 'self' https://cdnjs.cloudflare.com data:; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'")
}

// SecurityAndCORS はセキュリティヘッダ・CORS・CSRF検証・レート制限・ボディ上限を適用します
func SecurityAndCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		setSecurityHeaders(w, r, origin)

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			if origin != "" && !isAllowedOrigin(origin, r.Host) {
				writeJSONError(w, http.StatusForbidden, "不正なオリジンからのリクエストです")
				return
			}
			if secFetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); secFetchSite != "" && secFetchSite != "same-origin" && secFetchSite != "none" {
				writeJSONError(w, http.StatusForbidden, "クロスサイトリクエストは許可されていません")
				return
			}
		}

		if (r.Method == http.MethodPost && r.URL.Path == "/api/auth/login") ||
			(r.Method == http.MethodGet && r.URL.Path == "/api/auth/sso/callback") {
			if !allowRateLimit("login:"+clientIP(r), 20, time.Now()) {
				writeJSONError(w, http.StatusTooManyRequests, "リクエストが多すぎます。しばらく待ってから再試行してください")
				return
			}
		}

		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 1*1024*1024)
		}

		next.ServeHTTP(w, r)
	})
}

// Logging は構造化リクエストログを出力します
func Logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, status: http.StatusOK}

		next.ServeHTTP(rw, r)

		logPath := r.URL.Path
		if len(logPath) > 200 {
			logPath = logPath[:200]
		}
		slog.Info("handled request",
			"method", r.Method,
			"path", logPath,
			"status", rw.status,
			"ip", clientIP(r),
			"duration", time.Since(start).String(),
		)
	})
}

// Recovery はパニックを捕捉して 500 JSON を返却します
func Recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				slog.Error("panic recovered", "error", err)
				writeJSONError(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}
