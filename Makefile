# Enterprise Data Intelligence & AI Quality Fabric
COMPOSE      = docker compose --env-file .env.example
COMPOSE_SWFS = $(COMPOSE) -f docker-compose.yml -f docker-compose.seaweedfs.yml
CORE         = postgres objectstore lake-loader trino trino-worker trino-init api

.PHONY: install build test lint gate serve up up-seaweedfs down quality-trino test-trino e2e

install:        ## Python package + dev tools
	pip install -e ".[dev]"

build:          ## data -> gated models -> quality -> oversight -> evidence -> dashboard (local, ~3 s)
	aiqf build

test: lint      ## unit, API, SQL and governance tests (no cluster needed)
	pytest

lint:
	ruff check src tests airflow

gate:           ## fail if any model breaches the release policy
	aiqf gate

serve:          ## API on :8000  (/docs, /review, /dashboard)
	aiqf serve

up:             ## full stack: PostgreSQL + MinIO + Trino (coordinator + worker) + API
	$(COMPOSE) up -d --build $(CORE)

up-seaweedfs:   ## same, with SeaweedFS as the S3-compatible store
	$(COMPOSE_SWFS) up -d --build $(CORE)

down:
	$(COMPOSE_SWFS) down -v

quality-trino:  ## run every quality check through Trino
	AIQF_BACKEND=trino aiqf quality

test-trino:     ## integration tests against the running cluster
	pytest -m trino -p no:cacheprovider

e2e:            ## Playwright browser tests against the API on :8000
	cd e2e && npm install && npx playwright install chromium && npm test
