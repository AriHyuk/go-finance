run:
	go run ./cmd/api

build:
	go build -o bin/go-finance ./cmd/api

test:
	go test -v -cover ./...

vet:
	go vet ./...

# Docker commands
docker-up:
	docker compose up --build

docker-down:
	docker compose down

# Database migration (pass DATABASE_URL env var, e.g. postgres://user:pass@localhost:5432/go_finance?sslmode=disable)
migrate-up:
	migrate -path migrations -database "$(DATABASE_URL)" -verbose up

migrate-down:
	migrate -path migrations -database "$(DATABASE_URL)" -verbose down 1

.PHONY: run build test vet docker-up docker-down migrate-up migrate-down