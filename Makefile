PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
ENV ?= integration
export ENV DATE CHECK
export PATH := $(CURDIR)/.venv/bin:$(PATH)

.PHONY: sync test run sdr push check-sdr
sync test run sdr push check-sdr:
	$(PYTHON) -m tool $@
