//! Permanent release-liveness regression guard (#41).
//!
//! Ensures Amnion's crate packaging metadata, lockfile version synchronization,
//! crates.io publish workflow (`amnion-ai`), and tag-vs-version alignment guard
//! never silently drift or stall future releases.

use std::fs;
use std::path::Path;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn extract_package_field(cargo_toml: &str, key: &str) -> Option<String> {
    let mut in_package = false;
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_package = trimmed == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == key
        {
            return Some(v.trim().trim_matches('"').to_string());
        }
    }
    None
}

#[test]
fn crate_metadata_and_lockfile_stay_synchronized_for_crates_io_publication() {
    let cargo_toml = fs::read_to_string(repo_root().join("Cargo.toml")).expect("read Cargo.toml");
    let cargo_lock = fs::read_to_string(repo_root().join("Cargo.lock")).expect("read Cargo.lock");

    let pkg_name = extract_package_field(&cargo_toml, "name").expect("[package].name");
    let pkg_version = extract_package_field(&cargo_toml, "version").expect("[package].version");
    let license = extract_package_field(&cargo_toml, "license").expect("[package].license");
    let repository =
        extract_package_field(&cargo_toml, "repository").expect("[package].repository");
    let readme = extract_package_field(&cargo_toml, "readme").expect("[package].readme");

    // Package name must remain `amnion-ai` on crates.io while preserving `amnion` lib & bin.
    assert_eq!(pkg_name, "amnion-ai");
    assert_eq!(license, "MIT");
    assert_eq!(repository, "https://github.com/DecapodLabs/amnion");
    assert_eq!(readme, "README.md");
    assert!(
        cargo_toml.contains("[lib]\nname = \"amnion\""),
        "Cargo.toml must preserve `[lib] name = \"amnion\"`"
    );
    assert!(
        cargo_toml.contains("[[bin]]\nname = \"amnion\""),
        "Cargo.toml must preserve `[[bin]] name = \"amnion\"`"
    );

    // Semver sanity check: major.minor.patch
    let parts: Vec<&str> = pkg_version.split('.').collect();
    assert_eq!(
        parts.len(),
        3,
        "Cargo.toml version `{pkg_version}` must be valid semver"
    );
    assert!(
        parts.iter().all(|p| p.parse::<u32>().is_ok()),
        "Cargo.toml version `{pkg_version}` must have numeric semver components"
    );

    // Cargo.lock must contain the exact same version for `amnion-ai` so `cargo publish --locked` never fails.
    let expected_lock_entry = format!("name = \"amnion-ai\"\nversion = \"{pkg_version}\"");
    assert!(
        cargo_lock.contains(&expected_lock_entry),
        "Cargo.lock is out of sync with Cargo.toml (expected `{expected_lock_entry}`)"
    );
}

#[test]
fn release_workflow_enforces_release_plz_tag_alignment_and_locked_build() {
    assert!(
        !repo_root()
            .join(".github/workflows/publish-crates.yml")
            .exists(),
        "legacy publish-crates.yml must be retired in favor of release.yml"
    );

    let release_toml = fs::read_to_string(repo_root().join(".github/release.toml"))
        .expect("read .github/release.toml");
    assert!(
        release_toml.contains("git_tag_name = \"v{{ version }}\""),
        "release.toml must enforce v{{{{ version }}}} tag format"
    );
    assert!(
        release_toml.contains("changelog_update = true")
            && release_toml.contains("changelog_path = \"CHANGELOG.md\""),
        "release.toml must update CHANGELOG.md"
    );

    let workflow = fs::read_to_string(repo_root().join(".github/workflows/release.yml"))
        .expect("read .github/workflows/release.yml");

    assert!(
        workflow.contains("'v*'"),
        "release.yml must trigger on v* release tags"
    );
    assert!(
        workflow.contains("workflow_dispatch"),
        "release.yml must support workflow_dispatch"
    );
    assert!(
        workflow.contains("release-plz/action@v0.5")
            && workflow.contains("config: .github/release.toml")
            && workflow.contains("CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}"),
        "release.yml must automate crates.io publication via release-plz with CARGO_REGISTRY_TOKEN"
    );
    assert!(
        workflow.contains("v${CARGO_VERSION}") && workflow.contains("RELEASE_TAG"),
        "release.yml must fail-closed if a release tag drifts from Cargo.toml version"
    );
    assert!(
        workflow.contains("cargo build --release --locked --bin amnion"),
        "release.yml must build native Apple Silicon release binary with --locked"
    );

    let readme = fs::read_to_string(repo_root().join("README.md")).expect("read README.md");
    assert!(
        readme.contains("cargo install amnion-ai"),
        "README.md must document `cargo install amnion-ai`"
    );
}
