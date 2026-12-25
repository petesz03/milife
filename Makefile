.PHONY: check test fmt clippy web-install web-build web-test audit run-server clean

check:
	cargo check --workspace --all-targets

test:
	cargo test --workspace

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

run-server:
	RUST_LOG=info cargo run -p milife-server

web-install:
	cd web && npm ci

web-build:
	cd web && npm run build

web-test:
	cd web && npm run typecheck

audit:
	cargo audit || true
	cargo deny check advisories bans sources || true
	cd web && npm audit --audit-level=moderate || true

android-jni:
	./android/scripts/build-rust-jni.sh

clean:
	cargo clean
	rm -rf web/dist
