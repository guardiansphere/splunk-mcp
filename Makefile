PYTHON ?= python3
VENV   ?= .venv
PIP    := $(VENV)/bin/pip
PYTEST := $(VENV)/bin/pytest
CLI    := $(VENV)/bin/splunk-mcp

.DEFAULT_GOAL := help

.PHONY: help install test check clean

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

install: ## Create .venv and install splunk-mcp with dev dependencies
	$(PYTHON) -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -e ".[dev]"

test: ## Run the offline pytest unit test suite
	$(PYTEST) -v

check: ## Verify Splunk connectivity, auth, TLS, and metadata discovery
	$(CLI) --check

clean: ## Remove local build and cache files
	rm -rf build dist *.egg-info src/*.egg-info .pytest_cache .ruff_cache
	find . -type d -name __pycache__ -exec rm -rf {} +
