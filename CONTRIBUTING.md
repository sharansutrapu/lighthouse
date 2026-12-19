# Contributing to LightHouse

First off, thank you for considering contributing to LightHouse! We welcome contributions from everyone—whether it's reporting a bug, proposing a new feature, or submitting a Pull Request.

## How Can I Contribute?

### 1. Reporting Bugs
Before creating bug reports, please check the existing issues to see if the problem has already been reported. When you create a bug report, please include as many details as possible:
* Use a clear and descriptive title.
* Describe the exact steps to reproduce the problem.
* Provide specific examples or logs if applicable.
* Describe the behavior you observed after following the steps and point out what exactly is the problem.
* Explain which behavior you expected to see instead.

### 2. Suggesting Enhancements
Enhancement suggestions are tracked as GitHub issues. When creating an enhancement suggestion, please:
* Use a clear and descriptive title.
* Provide a step-by-step description of the suggested enhancement.
* Explain why this enhancement would be useful to most LightHouse users.

### 3. Pull Requests
1. **Fork the repo** and create your branch from `main`.
2. **If you've added code** that should be tested, add tests.
3. **Ensure the test suite passes**. Run `go test ./...` in the repository root (and `pnpm test` in `frontend/` for frontend changes). `make cover` runs both suites and enforces the coverage minimums in `.github/coverage-thresholds.json`; CI fails if coverage drops below them, so add tests with your change. Raise the minimums when coverage improves, never lower them to make a build pass.
4. **Update documentation** if you are modifying user-facing features (check `README.md` and `docs/`).
5. **Issue that PR!** We will review it as soon as we can.

## Local Development Setup

### Prerequisites
* Go 1.26+
* Node.js 22.12+ (Node.js 24 LTS recommended) and pnpm 10.34.9
* Docker

### Backend (Go)
1. Stay in the repository root (the Go module lives there).
2. Download dependencies: `go mod download`
3. Run the development server with a local database: `DB_PATH=./lighthouse.db go run .` (the default path, `/app/data/lighthouse.db`, only exists in the container image). Set `ADMIN_PASSWORD` to choose the initial `admin` password, otherwise a one-time password is printed to the log.

### Frontend (Vue 3)
1. Navigate to the `frontend` directory.
2. Install dependencies: `pnpm install --frozen-lockfile`
3. Run the tests: `pnpm test` (unit and component tests; Vue components are compiled by a small Node loader in `tests/helpers`, no browser or Vite needed)
4. Run the dev server: `pnpm run dev`

### Adding or changing API routes
`TestRouteMatrix_GoldenFile` compares the registered routes with `frontend/tests/fixtures/backend-routes.json`, and the frontend contract test checks every API call in `frontend/src` against that file. After adding or removing a route, classify it in the route policy matrix (`feat_apicli_routes.go`), regenerate the file with `UPDATE_ROUTES=1 go test -run TestRouteMatrix_GoldenFile .`, and add handler tests covering success, unauthenticated, forbidden and invalid-input cases.

By default, the backend runs on `http://localhost:8000`. Vite proxies `/api`,
`/auth`, and `/ws` to `http://127.0.0.1:8000`; set `LIGHTHOUSE_API_TARGET` when
the development backend runs elsewhere. Production images serve the frontend
directly from the Go server.

### Full Verification

Run the unit, race, and isolated integration gates described in
[the verification matrix](docs/VERIFICATION_MATRIX.md). The integration runner
requires explicit approval for privileged Docker-in-Docker containers and
does not use your local Docker workloads for destructive resource tests.
Do not treat skipped tests or a successful build alone as a completed review.

## Pull Request Guidelines

- We use standard [Go formatting tools](https://golang.org/cmd/gofmt/). Please format your Go code before submitting.
- Follow Vue 3 best practices for the frontend.
- Keep your commits atomic and your commit messages descriptive.

Thank you for contributing to LightHouse!
