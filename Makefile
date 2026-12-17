.PHONY: dev build check build-docker run-docker

dev:
	cd backend && PATH="$$PATH:/usr/local/go/bin" go run ./cmd/server

build:
	cd backend && PATH="$$PATH:/usr/local/go/bin" CGO_ENABLED=0 go build -o bin/server ./cmd/server

check:
	cd backend && PATH="$$PATH:/usr/local/go/bin" go vet ./... && PATH="$$PATH:/usr/local/go/bin" go test -v ./... && PATH="$$PATH:/usr/local/go/bin" go build ./...

build-docker:
	docker build -t teaming-chubu-airsoft-app:latest .

run-docker:
	docker run -p 8080:8080 --rm teaming-chubu-airsoft-app:latest
