.PHONY: build run test clean frontend backend dev dev-frontend init reset

# Build everything
build: backend frontend

# Backend binary
backend:
	go build -o bin/sealer ./cmd/sealer

# Frontend production build
frontend:
	cd web && npm run build

# Run the backend (reads .env automatically, serves API + built frontend)
run: backend
	./bin/sealer

# Development mode: go run reads .env automatically
dev:
	go run ./cmd/sealer/

# Frontend dev server (proxies /api to :8080)
dev-frontend:
	cd web && npm run dev

# Run all tests
test:
	go test ./... -v -count=1

# Clean build artifacts
clean:
	rm -rf bin/ web/dist/ sealer.db sealer.db-wal sealer.db-journal

# Reset database for a clean demo run
reset:
	./reset.sh

# First-time setup
init:
	@if [ ! -f .env ]; then \
		cp .env.example .env; \
		echo "✅ Created .env from .env.example — fill in your API keys"; \
	else \
		echo "ℹ️  .env already exists"; \
	fi
	cd web && npm install
	@echo ""
	@echo "Next steps:"
	@echo "  1. Edit .env with your API keys"
	@echo "  2. cd web && npm run build && cd .."
	@echo "  3. make dev"
