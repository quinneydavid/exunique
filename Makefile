# CI calls `make test` and `make lint`. Both build with Rattle: in CI, tools/dev/fetch-rattle.sh installs it first.
.PHONY: test lint corpus
test:
	bazel build //...
	bazel test //...

# Regenerate corpus .bin files from their case.toml sources.
corpus:
	bazel run //tools/mkreq -- --corpus $(CURDIR)/corpus

lint:
	@bash tools/dev/lint.sh
