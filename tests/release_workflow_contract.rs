//! Workflow contract tests for automated release cuts (release-plz),
//! native Apple Silicon release asset publication, downstream release cascade
//! emission, and verified release-only PR validation.

use std::fs;
use std::path::Path;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn assert_yaml_hygiene(path: &str, content: &str) {
    assert!(!content.trim().is_empty(), "{path} must not be empty");
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        assert!(
            !line.starts_with('\t'),
            "{path}:{line_no} must not use tab indentation in YAML"
        );
        let opens = line.matches("${{").count();
        let closes = line.matches("}}").count();
        assert_eq!(
            opens, closes,
            "{path}:{line_no} has unbalanced GitHub Actions expression delimiters"
        );
    }
    for required_root in ["name:", "on:", "permissions:", "jobs:"] {
        assert!(
            content.lines().any(|l| l.starts_with(required_root)),
            "{path} must declare top-level `{required_root}`"
        );
    }
}

fn classify_release_only_pr(
    event_name: &str,
    head_ref: &str,
    has_release_label: bool,
    changed_paths: &[&str],
) -> bool {
    if event_name != "pull_request" {
        return false;
    }
    let candidate = head_ref.starts_with("release-plz-")
        || head_ref.starts_with("release-please--")
        || has_release_label;
    if !candidate || changed_paths.is_empty() {
        return false;
    }
    changed_paths
        .iter()
        .all(|p| matches!(*p, "Cargo.toml" | "Cargo.lock" | "CHANGELOG.md"))
}

#[test]
fn release_toml_matches_decapod_release_plz_contract() {
    let content = fs::read_to_string(repo_root().join(".github/release.toml"))
        .expect("read .github/release.toml");

    assert!(content.contains("[workspace]"));
    assert!(content.contains("changelog_update = true"));
    assert!(content.contains("changelog_path = \"CHANGELOG.md\""));
    assert!(content.contains("git_tag_name = \"v{{ version }}\""));
    assert!(content.contains("pr_labels = [\"release\"]"));
    assert!(content.contains("allow_dirty = true"));
}

#[test]
fn release_workflow_contract_covers_release_plz_assets_cascade_and_secrets() {
    assert!(
        !repo_root()
            .join(".github/workflows/publish-crates.yml")
            .exists(),
        "legacy publish-crates.yml must be retired"
    );

    let workflow = fs::read_to_string(repo_root().join(".github/workflows/release.yml"))
        .expect("read .github/workflows/release.yml");
    assert_yaml_hygiene(".github/workflows/release.yml", &workflow);

    // Triggers
    assert!(workflow.contains("branches:\n      - main"));
    assert!(workflow.contains("tags:\n      - 'v*'"));
    assert!(workflow.contains("release:\n    types:\n      - published"));
    assert!(workflow.contains("workflow_dispatch:"));
    assert!(workflow.contains("release_pr_only:"));
    assert!(workflow.contains("type: boolean"));

    // Job 1: release-plz
    assert!(workflow.contains("  release-plz:\n"));
    assert!(workflow.contains("release-plz/action@v0.5"));
    assert!(workflow.contains("config: .github/release.toml"));
    assert!(workflow.contains("CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}"));
    assert!(workflow.contains("actions/create-github-app-token@v2"));
    assert!(workflow.contains("secrets.CASCADE_APP_ID"));
    assert!(workflow.contains("secrets.CASCADE_APP_PRIVATE_KEY"));
    assert!(workflow.contains("secrets.GH_APP_ID"));
    assert!(workflow.contains("secrets.GH_APP_PRIVATE_KEY"));
    assert!(workflow.contains("|| github.token"));
    assert!(workflow.contains("inputs.release_pr_only && 'release-pr'"));

    // Job 2: release-assets (native Apple Silicon + all 4 exact darkmatter assets)
    assert!(workflow.contains("  release-assets:\n"));
    assert!(workflow.contains("runs-on: macos-15"));
    assert!(workflow.contains("group: amnion-release-assets-"));
    assert!(workflow.contains("cancel-in-progress: false"));
    assert!(workflow.contains("cargo build --release --locked --bin amnion"));
    assert!(workflow.contains("./target/release/amnion --version"));
    assert!(workflow.contains("${RELEASE_TAG}\" != \"v${CARGO_VERSION}\""));
    for required_asset in [
        "dist/amnion",
        "dist/amnion.sha256",
        "dist/amnion-aarch64-apple-darwin",
        "dist/amnion-aarch64-apple-darwin.sha256",
    ] {
        assert!(
            workflow.contains(required_asset),
            "release.yml must stage and upload exact asset `{required_asset}`"
        );
    }
    assert!(workflow.contains("shasum -a 256 amnion > amnion.sha256"));
    assert!(workflow.contains(
        "shasum -a 256 amnion-aarch64-apple-darwin > amnion-aarch64-apple-darwin.sha256"
    ));
    assert!(workflow.contains("gh release create"));
    assert!(workflow.contains("gh release upload"));
    assert!(workflow.contains("--clobber"));

    // Job 3: emit-release-cascade
    assert!(workflow.contains("  emit-release-cascade:\n"));
    assert!(workflow.contains("needs: [release-assets]"));
    assert!(workflow.contains("skipped_unconfigured"));
    assert!(workflow.contains("upstream-release-published"));
    assert!(workflow.contains("decapodlabs.release_cascade.v1"));
    assert!(workflow.contains("DecapodLabs/amnion"));
    assert!(workflow.contains("--arg package \"amnion\""));
    assert!(workflow.contains("DecapodLabs/darkmatter"));
    assert!(workflow.contains("DecapodLabs/homebrew-tap"));
    assert!(workflow.contains("/repos/${target}/dispatches"));

    // Secret handling hygiene: boolean presence checks, no raw secret echo, no persisted git creds
    assert!(workflow.contains("HAS_CASCADE_APP_ID: ${{ secrets.CASCADE_APP_ID != '' }}"));
    assert!(workflow.contains("HAS_GH_APP_ID: ${{ secrets.GH_APP_ID != '' }}"));
    assert!(workflow.contains("persist-credentials: false"));
    for line in workflow.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("echo ") || trimmed.starts_with("printf ") {
            assert!(
                !trimmed.contains("secrets."),
                "workflow shell output must never interpolate secrets directly: {trimmed}"
            );
        }
    }
}

#[test]
fn decapod_validate_workflow_pins_decapod_and_classifies_release_only_prs_safely() {
    let workflow = fs::read_to_string(repo_root().join(".github/workflows/decapod-validate.yml"))
        .expect("read .github/workflows/decapod-validate.yml");
    assert_yaml_hygiene(".github/workflows/decapod-validate.yml", &workflow);

    // Pinned Decapod install from AGENTS.md header via GitHub Release tarball + .sha256 (no floating cargo-binstall)
    assert!(workflow.contains("<!-- decapod-release:"));
    assert!(workflow.contains("decapod-x86_64-unknown-linux-gnu.tar.xz"));
    assert!(workflow.contains(".sha256"));
    assert!(workflow.contains("sha256sum -c"));
    assert!(
        !workflow.contains("cargo-binstall") && !workflow.contains("cargo binstall"),
        "decapod-validate.yml must not use floating cargo binstall"
    );

    // Rust checks stay unconditional
    assert!(workflow.contains("cargo fmt --check"));
    assert!(workflow.contains("cargo test"));
    assert!(workflow.contains("cargo clippy --all-targets --all-features -- -D warnings"));

    // Immutable diff classification for release_only PRs
    assert!(workflow.contains("id: classify_release"));
    assert!(workflow.contains("release-plz-*"));
    assert!(workflow.contains("release-please--*"));
    assert!(workflow.contains("contains(github.event.pull_request.labels.*.name, 'release')"));
    assert!(
        workflow.contains("git diff --no-renames --name-only \"${CHANGE_BASE}..${CHANGE_HEAD}\"")
    );
    assert!(workflow.contains("Cargo.toml|Cargo.lock|CHANGELOG.md"));

    // Scoped validation env overrides for verified release_only PRs
    assert!(workflow.contains(
        "CHANGE_EVENT: ${{ steps.classify_release.outputs.release_only == 'true' && 'push' || github.event_name }}"
    ));
    assert!(workflow.contains("DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES:"));
    assert!(workflow.contains("steps.classify_release.outputs.release_only == 'true'"));
    assert!(workflow.contains("decapod validate --refresh-specs"));
}

#[test]
fn release_only_classifier_contract_rejects_non_release_paths_and_empty_diffs() {
    // Positive cases
    assert!(classify_release_only_pr(
        "pull_request",
        "release-plz-2026-12-25",
        false,
        &["Cargo.toml", "Cargo.lock", "CHANGELOG.md"],
    ));
    assert!(classify_release_only_pr(
        "pull_request",
        "release-please--branches--main",
        false,
        &["Cargo.toml", "Cargo.lock"],
    ));
    assert!(classify_release_only_pr(
        "pull_request",
        "chore/manual-release-0-6-0",
        true,
        &["Cargo.toml", "Cargo.lock", "CHANGELOG.md"],
    ));

    // Negative cases: fail-closed on non-release events, empty diffs, missing branch/label, or extra files
    assert!(!classify_release_only_pr(
        "push",
        "release-plz-2026-12-25",
        true,
        &["Cargo.toml"],
    ));
    assert!(!classify_release_only_pr(
        "pull_request",
        "release-plz-2026-12-25",
        true,
        &[],
    ));
    assert!(!classify_release_only_pr(
        "pull_request",
        "feat/regular-change",
        false,
        &["Cargo.toml", "Cargo.lock"],
    ));
    assert!(!classify_release_only_pr(
        "pull_request",
        "release-plz-sneaky",
        true,
        &["Cargo.toml", "Cargo.lock", "src/main.rs"],
    ));
    assert!(!classify_release_only_pr(
        "pull_request",
        "release-plz-sneaky",
        true,
        &["Cargo.toml", ".github/workflows/release.yml"],
    ));
    assert!(!classify_release_only_pr(
        "pull_request",
        "release-plz-sneaky",
        true,
        &["Cargo.toml", ".decapod/config.toml"],
    ));
    assert!(!classify_release_only_pr(
        "pull_request",
        "release-plz-sneaky",
        true,
        &["nested/Cargo.toml"],
    ));
}
