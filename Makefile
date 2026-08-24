.PHONY: up down dev worker beat migrate seed train test lint infra logs clean

# ── Infrastructure ─────────────────────────────────────────────────────────
infra:
	docker compose up -d postgres redis kafka zookeeper influxdb elasticsearch

up:
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f api worker beat

clean:
	docker compose down -v --remove-orphans

# ── Local Development ──────────────────────────────────────────────────────
dev:
	cd backend && uvicorn main:app --reload --host 0.0.0.0 --port 8000

worker:
	cd backend && celery -A worker.tasks.celery_app worker --loglevel=info --concurrency=4

beat:
	cd backend && celery -A worker.tasks.celery_app beat --loglevel=info

# ── Database ───────────────────────────────────────────────────────────────
migrate:
	cd backend && alembic upgrade head

migrate-create:
	cd backend && alembic revision --autogenerate -m "$(name)"

migrate-down:
	cd backend && alembic downgrade -1

seed:
	cd backend && python scripts/seed_data.py

# ── ML Training ────────────────────────────────────────────────────────────
train:
	curl -s -X GET http://localhost:8000/api/v1/analytics/model/train | python -m json.tool

# ── Quality ────────────────────────────────────────────────────────────────
test:
	cd backend && pytest tests/ -v --tb=short

lint:
	cd backend && ruff check . && mypy . --ignore-missing-imports

install:
	pip install -r backend/requirements.txt

# ── Utilities ──────────────────────────────────────────────────────────────
health:
	curl -s http://localhost:8000/health | python -m json.tool

capabilities:
	curl -s http://localhost:8000/api/v1/capabilities | python -m json.tool

docs:
	@echo "Swagger UI: http://localhost:8000/api/docs"
	@echo "ReDoc:      http://localhost:8000/api/redoc"
	@echo "Grafana:    http://localhost:3001  (admin/admin)"
	@echo "Prometheus: http://localhost:9090"
