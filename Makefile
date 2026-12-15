# Run `make help` for the list of targets. On Windows, use GNU make from Git Bash
# or MSYS2.

ifeq ($(OS),Windows_NT)
  EXE := .exe
  BINDIR ?= $(subst \,/,$(LOCALAPPDATA))/Programs/malscanit
else
  EXE :=
  BINDIR ?= $(HOME)/.local/bin
endif

CARGO ?= cargo
# podman or docker, whichever is installed
ENGINE ?= $(shell command -v podman >/dev/null 2>&1 && echo podman || echo docker)
IMAGE ?= malscanit
# The container build cannot see .git, so it is told the commit.
COMMIT := $(shell git describe --always --dirty --abbrev=7 '--exclude=*' 2>/dev/null)
BIN := target/release/malscanit$(EXE)
DEST := $(DESTDIR)$(BINDIR)
SOURCES := Cargo.toml Cargo.lock build.rs whitelist.txt $(wildcard .git/logs/HEAD .cargo/* src/*.rs definitions/* base64_patterns/*)

.DEFAULT_GOAL := build
.PHONY: help build test lint install uninstall macos linux windows cross image dist clean

help: ## Show this list
	@awk -F ':.*## ' '/^[a-z]+:.*## / { printf "  make %-10s %s\n", $$1, $$2 }' $(firstword $(MAKEFILE_LIST))
	@echo
	@echo "  BINDIR=$(BINDIR)"
	@echo "  ENGINE=$(ENGINE)"

build: $(BIN) ## Build for this computer (default)

# Built only when a source file is newer, so `sudo make install` after
# `make build` does not run cargo as root.
$(BIN): $(SOURCES)
	$(CARGO) build --release --locked
	@touch "$@"

test: ## Run the tests
	$(CARGO) test --locked

lint: ## Run clippy, with warnings as errors
	$(CARGO) clippy --locked --all-targets -- -D warnings

install: $(BIN) ## Build and install into BINDIR
	install -d "$(DEST)"
	install -m 755 "$(BIN)" "$(DEST)/malscanit$(EXE)"
	@echo "Installed $(DEST)/malscanit$(EXE)"
	@command -v malscanit >/dev/null 2>&1 || echo "Note: $(BINDIR) is not in your PATH."

uninstall: ## Remove it from BINDIR
	rm -f "$(DEST)/malscanit$(EXE)"

# Run after anything in dist/ changes, so the list always matches the files.
# Linux has sha256sum, and macOS has shasum.
CHECKSUMS = cd dist && { command -v sha256sum >/dev/null 2>&1 && sha256sum malscanit-* || shasum -a 256 malscanit-*; } > SHA256SUMS

macos: ## dist/: macOS program for Apple and Intel chips (needs a Mac)
	rustup target add aarch64-apple-darwin x86_64-apple-darwin
	$(CARGO) build --release --locked --target aarch64-apple-darwin
	$(CARGO) build --release --locked --target x86_64-apple-darwin
	mkdir -p dist
	lipo -create -output dist/malscanit-macos-universal \
	  target/aarch64-apple-darwin/release/malscanit target/x86_64-apple-darwin/release/malscanit
	$(CHECKSUMS)

# Both come out of one container build.
linux: cross ## dist/: static Linux programs (needs podman or docker)
windows: cross ## dist/: Windows program (needs podman or docker)
cross:
	$(ENGINE) build --build-arg COMMIT=$(COMMIT) --target artifacts -t $(IMAGE)-artifacts -f Containerfile .
	mkdir -p dist
	id=$$($(ENGINE) create $(IMAGE)-artifacts /none) && \
	  { $(ENGINE) cp "$$id:/." dist/; status=$$?; $(ENGINE) rm "$$id" >/dev/null; exit $$status; }
	$(CHECKSUMS)

image: ## Container image, tagged IMAGE (needs podman or docker)
	$(ENGINE) build --build-arg COMMIT=$(COMMIT) --target image -t $(IMAGE) -f Containerfile .

dist: macos cross ## Everything for release
	@cat dist/SHA256SUMS

clean: ## Delete build output
	$(CARGO) clean
	rm -rf dist
