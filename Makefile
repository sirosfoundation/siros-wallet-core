# siros-wallet-core Makefile

SHELL := /bin/bash
#
# Targets:
#   make check   — fmt --check, clippy -D warnings, tests, panic-site check
#   make audit   — cargo audit + cargo deny (needs cargo-audit / cargo-deny)
#   make clean   — remove build artifacts

.PHONY: all check fmt clippy doc test panic-sites audit clean

all: check

check: fmt clippy doc test panic-sites

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
	cargo clippy --locked --workspace --lib --no-default-features -- -D warnings

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --all-features

test:
	cargo test --locked --workspace --all-features

panic-sites:
	python3 scripts/check_panic_sites.py Cargo.toml

audit:
	cargo audit
	cargo deny check

clean:
	cargo clean

# ── engine-adapter-sdk bindings ──────────────────────────────────────────
# The UniFFI bindings of the engine core, generated from the cdylib exactly
# as siros-wscd-manager does. Committed bindings must match a fresh
# generation. check-bindings fails when they do not, and CI runs it through
# kotlin-smoke.

.PHONY: bindings bindings-kotlin bindings-swift check-bindings

SDK_CRATE := engine-adapter-sdk

# The cdylib's extension follows the host: .so on Linux and Android,
# .dylib on macOS (the bindings and the xcframework recipes build the
# host cdylib to generate from).
HOST_LIB_EXT := $(shell uname -s | grep -q Darwin && echo dylib || echo so)
SDK_LIB := libengine_adapter_sdk.$(HOST_LIB_EXT)

# Bindgen reads the built cdylib. Generate one platform at a time with the
# features of that platform's release. Only Android ships picker registration.
.NOTPARALLEL: bindings
bindings: bindings-swift bindings-kotlin

bindings-kotlin: SDK_FEATURES := mls,picker
bindings-swift: SDK_FEATURES := mls
bindings-kotlin bindings-swift: bindings-%:
	@mkdir -p bindings/$*
	cargo build --locked -p $(SDK_CRATE) --features $(SDK_FEATURES)
	cargo run --locked -p $(SDK_CRATE) --features bindgen,$(SDK_FEATURES) --bin uniffi-bindgen -- \
		generate --library "$(BUILD_DIR)/debug/$(SDK_LIB)" \
		--language $* --out-dir bindings/$*
	python3 scripts/redact_bindings.py $*

check-bindings: bindings
	@found=0; \
	while IFS= read -r -d '' f; do \
		test -s "$$f" || { echo "::error::$$f is empty"; exit 1; }; \
		grep -q "requestTxCode\|request_tx_code" "$$f" || { echo "::error::$$f has no Host surface"; exit 1; }; \
		echo "$$f: $$(wc -l < "$$f") lines"; \
		found=$$((found + 1)); \
	done < <(find bindings \( -name '*.kt' -o -name '*.swift' \) -print0); \
	test "$$found" -ge 2 || { echo "::error::expected Kotlin and Swift bindings, found $$found"; exit 1; }
	@# The committed bindings must equal what `make bindings` generates. A
	@# changed, deleted or new file under bindings/ is stale.
	@stale=$$(git status --porcelain --untracked-files=all -- bindings/); \
	test -z "$$stale" || { \
		while IFS= read -r line; do \
			echo "::error file=$${line:3}::$${line:3} differs from the output of make bindings. Commit the regenerated bindings."; \
		done <<< "$$stale"; \
		git diff --stat -- bindings/; \
		exit 1; \
	}

# ── the mini-wallet page (the OIDF conformance harness) ──────────────────
# wasm-pack builds the browser module; the page directory assembles the
# harness (index.html, wallet.js, wallet_glue.js) and the built pkg into
# target/wasm-page — serve it as the wallet under test for the
# conformance suites (docs/oidf-conformance.md).
.PHONY: wasm-page

wasm-page:
	wasm-pack build --target web crates/engine-adapter-wasm --out-dir $(CURDIR)/target/wasm-pkg
	@mkdir -p target/wasm-page
	cp crates/engine-adapter-wasm/page/index.html crates/engine-adapter-wasm/page/wallet.js crates/engine-adapter-wasm/page/mini-wallet.json crates/engine-adapter-wasm/page/mini-test.crl target/wasm-page/
	cp crates/siros-testkit/locales/cldr/en.mf2 crates/siros-testkit/locales/en/openid4vp.mf2 target/wasm-page/
	@mkdir -p target/wasm-page/pkg
	cp -r target/wasm-pkg/* target/wasm-page/pkg/
	sed 's|../pkg/engine_adapter_wasm.js|./pkg/engine_adapter_wasm.js|' \
		crates/engine-adapter-wasm/page/wallet_glue.js > target/wasm-page/wallet_glue.js

# ── the npm package (@sirosfoundation/siros-wallet-core) ─────────────────
# The release build composes with the npm metadata overlay into
# target/npm-pkg: `make npm-publish-dry` validates the tarball,
# `make npm-publish VERSION=<x.y.z>` publishes it (the first, manual
# publication — npm login required; the tag-driven workflow publishes
# the rest through OIDC trusted publishing, .github/workflows/npm-publish.yml).
.PHONY: npm-pkg npm-prover npm-publish-dry npm-publish
NPM_PROFILE ?= release

# Keep source lines in dev without embedding all dependency types in the browser.
npm-pkg: export CARGO_PROFILE_DEV_DEBUG ?= line-tables-only
npm-pkg:
	# wasm-pack leaves obsolete JS modules behind when switching branches.
	rm -rf -- target/npm-pkg
	wasm-pack build --$(NPM_PROFILE) --target web crates/engine-adapter-wasm --out-dir "$(CURDIR)/target/npm-pkg"
	$(MAKE) wallet-locales LOCALES_OUT="$(CURDIR)/target/npm-pkg/locales"
	node crates/engine-adapter-wasm/npm/prepare.mjs "$(CURDIR)/target/npm-pkg" --version $(VERSION)

npm-prover:
	python3 proving/v2/stage.py
	bash proving/v2/package.sh

npm-publish-dry:
	$(MAKE) npm-pkg NPM_PROFILE=release VERSION=$(VERSION)
	# --tag next: npm refuses a prerelease VERSION (the compose check's
	# 0.0.0-compose) without an explicit dist-tag; a plain release version
	# is unaffected. The dry run publishes nowhere - the tag only satisfies
	# the prerelease rule.
	cd target/npm-pkg && npm publish --dry-run --tag next

npm-publish:
	@test -n "$(VERSION)" || (echo 'usage: make npm-publish VERSION=<x.y.z>'; exit 1)
	$(MAKE) npm-pkg NPM_PROFILE=release VERSION=$(VERSION)
	cd target/npm-pkg && npm publish --access public

# ── the mobile packaging (AAR / XCFramework) ──────────────────────────────
# Cross-compiles the engine-adapter-sdk for Android arm64 and iOS, and
# packages the bindings. Mirrors siros-wscd-manager's Makefile, whose
# recipes are proven on real xcodebuild and gradle consumers.

# The version of the SDK crate, for the artifact names. The release
# workflow passes VERSION explicitly from the tag.
VERSION := $(shell cargo metadata --no-deps --format-version 1 | python3 -c "import sys,json; [print(p['version']) for p in json.load(sys.stdin)['packages'] if p['name']=='engine-adapter-sdk']")

# Maven coordinates: consumers resolve org.siros:siros-wallet-core.
MAVEN_GROUP    := org.siros
MAVEN_ARTIFACT := siros-wallet-core

ANDROID_TARGETS := aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
IOS_TARGETS := aarch64-apple-ios
# The Intel simulator target (x86_64-apple-ios-sim) is gone: Apple
# removed the Intel iOS-simulator SDK in Xcode 26 and Rust 1.99 dropped
# the target with it. Apple Silicon simulators take the aarch64 slice.
IOS_SIM_TARGETS := aarch64-apple-ios-sim

.PHONY: android ios xcframework aar pom picker

BUILD_DIR := $(or $(CARGO_TARGET_DIR),target)
AAR := target/siros-wallet-core-$(VERSION).aar

# The Android encoder and discovery module share the snapshot format in
# siros-picker. Build both from the same checkout and locked dependencies.
picker:
	rustup target add wasm32-unknown-unknown
	cargo build --locked --release --target wasm32-unknown-unknown -p siros-picker --no-default-features --features android
	@mkdir -p target
	cp "$(BUILD_DIR)/wasm32-unknown-unknown/release/siros_picker.wasm" target/matcher.wasm
	node scripts/check_picker.mjs target/matcher.wasm > target/matcher.wasm.sha256

.PHONY: sdk-fixture
sdk-fixture:
	rm -rf -- target/sdk-fixture
	cargo run --locked --quiet -p siros-testkit --example sdk_fixture
	cargo run --locked --quiet -p engine-adapter-sdk --example proof_fixture

.PHONY: measure-picker
measure-picker: picker
	set -o pipefail; cargo run -q --locked --release -p siros-picker --example picker_snapshots | node scripts/measure_picker.mjs target/matcher.wasm

# Android cross-compilation (requires cargo-ndk — the release runner
# installs it; the plain cargo target cannot name the NDK linker).
android: $(foreach t,$(ANDROID_TARGETS),android-$(t))

android-%:
	rustup target add $*
	CARGO_PROFILE_RELEASE_STRIP=symbols cargo ndk --target $* --platform 28 -- build --locked -p engine-adapter-sdk --release --features mls,picker

ios: $(IOS_TARGETS) $(IOS_SIM_TARGETS)

# xcodebuild takes one static archive per slice. bindings-swift builds the
# dynamic host library separately for UniFFI. Both use the same MLS surface.
APPLE_ARCHIVE := cargo rustc --locked -p $(SDK_CRATE) --lib --crate-type staticlib --release --features mls

$(IOS_TARGETS) $(IOS_SIM_TARGETS):
	rustup target add $@
	$(APPLE_ARCHIVE) --target $@

xcframework: ios bindings-swift
	# SwiftPM also links the local macOS host.
	$(APPLE_ARCHIVE)
	@rm -rf target/xcframework
	# The modulemap: plain "module", not "framework module" — this
	# XCFramework is built from static libraries (-library/-headers), so
	# the framework form fails at import time. The headers nest under
	# engine_adapter_sdkFFI/ so two static-archive XCFrameworks linked
	# into one product do not collide in Xcode's shared include/
	# directory (the wscd-manager finding, confirmed on a real
	# xcodebuild).
	@mkdir -p target/Headers/engine_adapter_sdkFFI
	@cp bindings/swift/engine_adapter_sdkFFI.h target/Headers/engine_adapter_sdkFFI/
	@echo 'module engine_adapter_sdkFFI { header "engine_adapter_sdkFFI.h" export * }' \
		> target/Headers/engine_adapter_sdkFFI/module.modulemap
	xcodebuild -create-xcframework \
		-library "$(BUILD_DIR)/release/libengine_adapter_sdk.a" -headers target/Headers \
		-library "$(BUILD_DIR)/$(IOS_TARGETS)/release/libengine_adapter_sdk.a" \
		-headers target/Headers \
		-library "$(BUILD_DIR)/$(IOS_SIM_TARGETS)/release/libengine_adapter_sdk.a" \
		-headers target/Headers \
		-output target/xcframework/engine_adapter_sdk.xcframework
	@echo "XCFramework created at target/xcframework/engine_adapter_sdk.xcframework"

# ── AAR packaging (mirrors siros-wscd-manager) ────────────────────────────
# The AAR ships the native .so libraries; the UniFFI Kotlin bindings are
# consumed as vendored source by the SDK, so an empty classes.jar
# satisfies the AAR layout. JNA is provided transitively via the POM.

.PHONY: wallet-locales
LOCALES_OUT ?= target/siros
wallet-locales:
	@for language in en de el fi pt sv; do \
	  dir="$(LOCALES_OUT)/$$language"; \
	  mkdir -p "$$dir" && cp crates/siros-testkit/locales/cldr/$$language.mf2 "$$dir/formats.mf2" && \
	  for name in openid4vp paso qes zkp; do cp crates/siros-testkit/locales/$$language/$$name.mf2 "$$dir/" || exit 1; done || exit 1; \
	done

aar: android picker
	@rm -rf target/aar target/aar-classes
	@mkdir -p target/aar/assets target/aar/jni/arm64-v8a target/aar/jni/armeabi-v7a target/aar/jni/x86_64
	cp target/matcher.wasm target/matcher.wasm.sha256 target/aar/assets/
	$(MAKE) wallet-locales LOCALES_OUT=target/aar/assets/siros
	cp "$(BUILD_DIR)/aarch64-linux-android/release/libengine_adapter_sdk.so" target/aar/jni/arm64-v8a/
	cp "$(BUILD_DIR)/armv7-linux-androideabi/release/libengine_adapter_sdk.so" target/aar/jni/armeabi-v7a/
	cp "$(BUILD_DIR)/x86_64-linux-android/release/libengine_adapter_sdk.so" target/aar/jni/x86_64/
	@echo '<?xml version="1.0" encoding="utf-8"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.siros.engine"/>' \
		> target/aar/AndroidManifest.xml
	@mkdir -p target/aar-classes/META-INF
	@printf 'Manifest-Version: 1.0\n' > target/aar-classes/META-INF/MANIFEST.MF
	cd target/aar-classes && zip -qr ../aar/classes.jar .
	cd target/aar && zip -r ../aar-classes/core.zip .
	unzip -p target/aar-classes/core.zip assets/matcher.wasm | cmp - target/matcher.wasm
	unzip -p target/aar-classes/core.zip assets/matcher.wasm.sha256 | cmp - target/matcher.wasm.sha256
	mv target/aar-classes/core.zip "$(AAR)"
	@echo "AAR created at $(AAR)"

# ── Maven POM (for publishing the AAR by coordinates) ─────────────────────

pom:
	@mkdir -p target
	@printf '%s\n' \
	  '<?xml version="1.0" encoding="UTF-8"?>' \
	  '<project xmlns="http://maven.apache.org/POM/4.0.0"' \
	  '         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"' \
	  '         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">' \
	  '  <modelVersion>4.0.0</modelVersion>' \
	  '  <groupId>$(MAVEN_GROUP)</groupId>' \
	  '  <artifactId>$(MAVEN_ARTIFACT)</artifactId>' \
	  '  <version>$(VERSION)</version>' \
	  '  <packaging>aar</packaging>' \
	  '  <name>siros-wallet-core</name>' \
	  '  <description>The SIROS wallet engine core: the native engine behind the Android SDK.</description>' \
	  '  <url>https://github.com/sirosfoundation/siros-wallet-core</url>' \
	  '  <licenses>' \
	  '    <license><name>BSD 2-Clause License</name><url>https://opensource.org/license/bsd-2-clause</url></license>' \
	  '  </licenses>' \
	  '  <dependencies>' \
	  '    <dependency>' \
	  '      <groupId>net.java.dev.jna</groupId>' \
	  '      <artifactId>jna</artifactId>' \
	  '      <version>5.17.0</version>' \
	  '      <scope>compile</scope>' \
	  '    </dependency>' \
	  '  </dependencies>' \
	  '</project>' \
	  > target/$(MAVEN_ARTIFACT)-$(VERSION).pom
	@echo "POM created at target/$(MAVEN_ARTIFACT)-$(VERSION).pom"

# ── the JVM async smoke ──────────────────────────────────────────────────
# Compiles the generated Kotlin bindings plus the smoke against the built
# cdylib and runs it: the JVM implements the engine's async ports, drives
# an exported async flow, and the Rust side awaits the foreign callbacks.
# Toolchain overridable for CI (KOTLINC, COROUTINES_JAR, JNA_JAR,
# STDLIB_JAR).

KOTLINC ?= /tmp/opencode/kotlinc/bin/kotlinc
COROUTINES_JAR ?= /tmp/opencode/coroutines.jar
JNA_JAR ?= /tmp/opencode/jna.jar
STDLIB_JAR ?= /tmp/opencode/stdlib.jar

.PHONY: kotlin-smoke

kotlin-smoke: bindings check-bindings
	mkdir -p target/kotlin-smoke
	$(KOTLINC) -classpath "$(COROUTINES_JAR):$(JNA_JAR)" -d target/kotlin-smoke \
		bindings/kotlin/uniffi/engine_adapter_sdk/engine_adapter_sdk.kt \
		crates/engine-adapter-sdk/bindings-test/src/main/kotlin/Main.kt \
		crates/engine-adapter-sdk/bindings-test/src/main/kotlin/EngineSmoke.kt
	java -classpath "target/kotlin-smoke:$(COROUTINES_JAR):$(JNA_JAR):$(STDLIB_JAR)" \
		-Djna.library.path=target/debug MainKt
