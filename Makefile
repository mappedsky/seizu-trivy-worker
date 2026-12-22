IMAGE ?= seizu-trivy-worker:dev

.PHONY: sync test lint build check

sync:
	uv sync --frozen

test: sync
	uv run --frozen --no-sync pytest

lint: sync
	uv run --frozen --no-sync pre-commit run --all-files

build:
	docker buildx build --load --tag $(IMAGE) .

check: sync build
	scripts/check-image.sh $(IMAGE)
