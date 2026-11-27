# Enterprise Data Intelligence & AI Quality Fabric
COMPOSE      = docker compose
COMPOSE_SWFS = $(COMPOSE) -f docker-compose.yml -f docker-compose.seaweedfs.yml
CORE         = postgres objectstore lake-loader trino-certs trino trino-worker trino-init api
TRINO_ENV    = TRINO_CA_FILE=secrets/trino/trino.pem TRINO_CREDENTIALS_FILE=secrets/trino_users.local.json

.PHONY: install secrets build test lint gate serve up up-seaweedfs down quality-trino test-trino e2e

install:        ## Python package + dev tools
	pip install -e ".[dev]"

secrets:        ## generate every credential (idempotent): .env, Trino users, API keys
	aiqf init-secrets

build:          ## data -> gated models -> quality -> oversight -> evidence -> dashboard (local, ~3 s)
	aiqf build

test: lint      ## unit, API, SQL and governance tests (no cluster needed)
	pytest

lint:
	ruff check src tests airflow

gate:           ## fail if any model breaches the release policy
	aiqf gate

serve:          ## API on 127.0.0.1:8000 with the generated hashed keys (/docs, /review, /dashboard)
	AIQF_API_KEYS_FILE=secrets/api_keys.json aiqf serve

up: secrets     ## full stack: PostgreSQL + MinIO + Trino (TLS, auth; coordinator + worker) + API
	$(COMPOSE) up -d --build $(CORE)

up-seaweedfs: secrets  ## same, with SeaweedFS as the S3-compatible store (not MinIO)
	$(COMPOSE_SWFS) up -d --build $(CORE)

down:
	$(COMPOSE_SWFS) down -v

quality-trino:  ## run every quality check through Trino
	$(TRINO_ENV) AIQF_BACKEND=trino aiqf quality

test-trino:     ## integration tests against the running cluster
	set -a; . ./.env; set +a; $(TRINO_ENV) pytest -m trino -p no:cacheprovider

e2e:            ## Playwright browser tests against the API on :8000
	cd e2e && npm install && npx playwright install chromium && npm test
