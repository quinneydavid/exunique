# CI calls `make test` and `make lint`. Both build with Rattle: in CI, tools/dev/fetch-rattle.sh installs it first.
.PHONY: test lint corpus rules
test:
	bazel build //...
	bazel test //...

# Regenerate corpus .bin files from their case.toml sources.
corpus:
	bazel run //tools/mkreq -- --corpus $(CURDIR)/corpus

# Regenerate RULES.md, rules/rules.json and rules/modsecurity/*.conf from rules/catalogue.toml.
rules:
	bazel run //tools/rules:rulegen -- --catalogue $(CURDIR)/rules/catalogue.toml --corpus $(CURDIR)/corpus --out $(CURDIR)

lint:
	@bash tools/dev/lint.sh
