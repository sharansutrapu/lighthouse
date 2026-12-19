.PHONY: dev build install docker-build up down clean test cover

# test runs the backend and frontend suites; cover also enforces the coverage
# minimums from .github/coverage-thresholds.json, exactly as CI does.
test:
	@go test ./... -count=1
	@pnpm run --prefix frontend test

cover:
	@go test ./... -count=1 -coverprofile=coverage.out | tee coverage.txt
	@node --test scripts/*.test.mjs
	@node scripts/check-go-coverage.mjs coverage.txt
	@pnpm run --prefix frontend test:coverage

dev:
	@echo "Starting development server..."
	@DB_PATH=$${DB_PATH:-./lighthouse.db} go run . & pnpm run --prefix frontend dev

build:
	@echo "Building frontend..."
	@pnpm install --prefix frontend --frozen-lockfile
	@pnpm run --prefix frontend build
	@echo "Building backend..."
	@go build -o lighthouse .

install: build
	@echo "Installing lighthouse to /usr/local/bin (may require sudo)..."
	@install -m 755 lighthouse /usr/local/bin/lighthouse
	@echo "Installed: lighthouse (run 'lighthouse help')"

docker-build:
	@echo "Building Docker image..."
	@docker build -t lighthouse:latest .

up:
	@echo "Starting LightHouse..."
	@docker compose up --build -d

down:
	@echo "Stopping containers..."
	@docker compose down

clean:
	@rm -rf lighthouse frontend/dist coverage.out coverage.txt
	@echo "Cleaned up."
