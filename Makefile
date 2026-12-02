.PHONY: dev web build test run clean

BIN := bin/nomad-andy

web:
	cd web && npm ci && npm run build

build: web
	go build -o $(BIN) ./cmd/nomad-andy

# Go-only build (uses whatever UI build is already embedded).
build-go:
	go build -o $(BIN) ./cmd/nomad-andy

test:
	go vet ./...
	go test ./...

run: build-go
	./$(BIN)

# Run the backend, and the Vite dev server (proxies /api to :8080) in parallel.
dev:
	@echo "Start backend: go run ./cmd/nomad-andy   |   UI: cd web && npm run dev"

clean:
	rm -rf bin data internal/webui/dist/assets
