SHELL := /usr/bin/env bash
PYTHON := $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi)

.PHONY: help test check deploy verify health status stats bans report emergency-unblock

help: ## Show available SOC-Server operational & DevSecOps targets
	@echo "SOC-Server Operational & DevSecOps Targets:"
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  make %-18s %s\n", $$1, $$2}'

test: ## Run the stdlib unittest suite (honeypot, engine, rules, socctl, report)
	$(PYTHON) -m unittest discover -s tests -t . -p "test_*.py" -v

check: ## Run syntax checks, config validations, Suricata -T, and all unit tests
	$(PYTHON) scripts/socctl.py check

deploy: ## Atomically validate and deploy all SOC configs & systemd services (requires sudo)
	sudo bash scripts/deploy_configs.sh

verify: ## Run live end-to-end pipeline verification (requires sudo)
	sudo bash scripts/verify_e2e.sh

health: ## Run platform healthcheck across systemd, JVM heap, sockets, and nftables
	sudo bash scripts/healthcheck.sh

status: ## Show unified SOC operational status via socctl
	$(PYTHON) scripts/socctl.py status

bans: ## List active dynamically blocked IPv4 addresses in nftables (requires sudo)
	sudo $(PYTHON) scripts/socctl.py bans

stats: ## Display aggregated honeypot & active defense threat statistics
	$(PYTHON) scripts/socctl.py stats

report: ## Generate Markdown threat summary report to logs/reports/daily-latest.md
	$(PYTHON) scripts/soc_report.py --all --archive-dir logs/reports

emergency-unblock: ## Flush all dynamically banned IPs from nftables blocked_ips (requires sudo)
	bash scripts/emergency_unblock.sh

