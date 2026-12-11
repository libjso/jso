SUBDIRS = src tests/unit tests/integration tests/suite
CLANG_FORMAT ?= clang-format

check-unit:
	$(MAKE) -C tests/unit check

check-integration:
	$(MAKE) -C tests/integration check

check-suite:
	$(MAKE) -C tests/suite check

format:
	find src -name '*.c' -or -name '*.h' | \
		grep -v -E '(\.tab\.|_scanner\.c|_scanner_defs\.h)' | \
		xargs $(CLANG_FORMAT) -i
	find tests/integration -name '*.c' -or -name '*.h' | xargs $(CLANG_FORMAT) -i
	find tests/unit -name '*.c' -or -name '*.h' | xargs $(CLANG_FORMAT) -i
	$(CLANG_FORMAT) -i tests/suite/*.c

format-check:
	find src -name '*.c' -or -name '*.h' | \
		grep -v -E '(\.tab\.|_scanner\.c|_scanner_defs\.h)' | \
		xargs $(CLANG_FORMAT) --dry-run --Werror
	find tests/integration -name '*.c' -or -name '*.h' | xargs $(CLANG_FORMAT) --dry-run --Werror
	find tests/unit -name '*.c' -or -name '*.h' | xargs $(CLANG_FORMAT) --dry-run --Werror
	$(CLANG_FORMAT) --dry-run --Werror tests/suite/*.c

.PHONY: check-unit check-integration check-suite format format-check
