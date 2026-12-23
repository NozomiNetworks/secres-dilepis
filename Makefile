.PHONY: install lint mypy test check up down logs

install:
	poetry install

lint:
	poetry run ruff check .

mypy:
	poetry run mypy

test:
	poetry run python -m unittest discover -s tests -t .

check: lint mypy test

up:
	mkdir -p logs
	docker compose up -d --build

down:
	docker compose down

logs:
	tail -f logs/dilepis.json
