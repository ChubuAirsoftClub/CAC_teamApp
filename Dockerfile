# syntax=docker/dockerfile:1

# ==========================================
# Stage 1: Build Backend (Go net/http)
# ==========================================
FROM golang:1.27-alpine AS backend-builder
ENV GOTOOLCHAIN=auto
WORKDIR /app/backend

COPY backend/go.mod backend/go.sum ./
RUN go mod download

COPY backend/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -mod=readonly -trimpath -ldflags="-s -w" -o /app/server ./cmd/server

# ==========================================
# Stage 2: Runtime Container (Cloud Run ready)
# ==========================================
FROM alpine:3.23 AS runner
RUN apk --no-cache add ca-certificates tzdata && adduser -D -u 10001 appuser

WORKDIR /app

COPY --from=backend-builder /app/server ./server
COPY static ./static

ENV PORT=8080
ENV STATIC_DIR=/app/static

USER appuser
EXPOSE 8080

ENTRYPOINT ["/app/server"]
