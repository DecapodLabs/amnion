#!/usr/bin/env python3
"""Contract tests for Amnion release-plz, Apple Silicon release assets,
downstream release cascade emission, and pinned Decapod / release-only PR validation.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import unittest

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    tomllib = None  # Python < 3.11 fallback parser below

REPO_ROOT = Path(__file__).resolve().parent.parent


def parse_toml(text: str) -> dict:
    if tomllib is not None:
        return tomllib.loads(text)
    result: dict = {}
    current = result
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            current = result.setdefault(section, {})
            continue
        if "=" in line:
            key, val = [part.strip() for part in line.split("=", 1)]
            if val == "true":
                current[key] = True
            elif val == "false":
                current[key] = False
            elif (val.startswith("[") and val.endswith("]")) or (
                val.startswith('"') and val.endswith('"')
            ):
                current[key] = json.loads(val)
            else:
                current[key] = val
    return result


def load_yaml_via_ruby(rel_path: str) -> dict:
    ruby = shutil.which("ruby")
    if ruby is None:
        raise unittest.SkipTest("ruby not installed on PATH")
    path = REPO_ROOT / rel_path
    proc = subprocess.run(
        [
            ruby,
            "-ryaml",
            "-rjson",
            "-e",
            "puts JSON.generate(YAML.load_file(ARGV[0]))",
            str(path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    doc = json.loads(proc.stdout)
    if not isinstance(doc, dict):
        raise AssertionError(f"{rel_path} did not parse into a YAML mapping")
    return doc


class ReleaseWorkflowContractTests(unittest.TestCase):
    def test_release_toml_matches_decapod_convention(self) -> None:
        release_toml_path = REPO_ROOT / ".github" / "release.toml"
        self.assertTrue(release_toml_path.is_file(), ".github/release.toml must exist")
        parsed = parse_toml(release_toml_path.read_text(encoding="utf-8"))
        ws = parsed.get("workspace", {})
        self.assertIs(ws.get("changelog_update"), True)
        self.assertEqual(ws.get("changelog_path"), "CHANGELOG.md")
        self.assertEqual(ws.get("git_tag_name"), "v{{ version }}")
        self.assertEqual(ws.get("pr_labels"), ["release"])
        self.assertIs(ws.get("allow_dirty"), True)

    def test_legacy_publish_crates_workflow_is_retired(self) -> None:
        self.assertFalse(
            (REPO_ROOT / ".github" / "workflows" / "publish-crates.yml").exists(),
            "legacy .github/workflows/publish-crates.yml must be retired",
        )

    def test_release_workflow_yaml_jobs_assets_cascade_and_secrets(self) -> None:
        rel_path = ".github/workflows/release.yml"
        raw = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        doc = load_yaml_via_ruby(rel_path)

        # Ruby YAML parses unquoted `on` key as boolean True -> "true" in JSON
        triggers = doc.get("on") or doc.get("true")
        self.assertIsInstance(triggers, dict)
        self.assertIn("main", triggers["push"]["branches"])
        self.assertIn("v*", triggers["push"]["tags"])
        self.assertIn("published", triggers["release"]["types"])
        self.assertEqual(
            triggers["workflow_dispatch"]["inputs"]["release_pr_only"]["type"],
            "boolean",
        )

        jobs = doc["jobs"]
        self.assertEqual(
            list(jobs.keys()),
            ["release-plz", "release-assets", "emit-release-cascade"],
        )

        # Job 1: release-plz
        rplz = jobs["release-plz"]
        self.assertEqual(rplz["runs-on"], "ubuntu-latest")
        self.assertEqual(rplz["permissions"]["contents"], "write")
        self.assertEqual(rplz["permissions"]["pull-requests"], "write")
        rplz_text = json.dumps(rplz)
        for required in [
            "release-plz/action@v0.5",
            ".github/release.toml",
            "CARGO_REGISTRY_TOKEN",
            "CASCADE_APP_ID",
            "CASCADE_APP_PRIVATE_KEY",
            "GH_APP_ID",
            "GH_APP_PRIVATE_KEY",
            "github.token",
            "release-pr",
        ]:
            self.assertIn(required, rplz_text)

        # Job 2: release-assets (native Apple Silicon + exact 4 darkmatter assets)
        assets = jobs["release-assets"]
        self.assertEqual(assets["runs-on"], "macos-15")
        self.assertEqual(assets["permissions"]["contents"], "write")
        self.assertIs(assets["concurrency"]["cancel-in-progress"], False)
        assets_text = json.dumps(assets)
        for required in [
            "cargo build --release --locked --bin amnion",
            "./target/release/amnion --version",
            "dist/amnion",
            "dist/amnion.sha256",
            "dist/amnion-aarch64-apple-darwin",
            "dist/amnion-aarch64-apple-darwin.sha256",
            "gh release create",
            "gh release upload",
            "--clobber",
        ]:
            self.assertIn(required, assets_text)

        # Job 3: emit-release-cascade
        cascade = jobs["emit-release-cascade"]
        self.assertEqual(cascade["needs"], ["release-assets"])
        cascade_text = json.dumps(cascade)
        for required in [
            "CASCADE_APP_ID",
            "CASCADE_APP_PRIVATE_KEY",
            "GH_APP_ID",
            "GH_APP_PRIVATE_KEY",
            "skipped_unconfigured",
            "upstream-release-published",
            "decapodlabs.release_cascade.v1",
            "DecapodLabs/amnion",
            "DecapodLabs/darkmatter",
            "DecapodLabs/homebrew-tap",
        ]:
            self.assertIn(required, cascade_text)

        # Secret handling hygiene
        self.assertIn("secrets.CASCADE_APP_ID != ''", raw)
        self.assertIn("secrets.GH_APP_ID != ''", raw)
        self.assertIn("persist-credentials: false", raw)
        for line in raw.splitlines():
            stripped = line.strip()
            if stripped.startswith(("echo ", "printf ")):
                self.assertNotIn("secrets.", stripped)

    def test_decapod_validate_workflow_pinned_install_and_release_only_pr(self) -> None:
        rel_path = ".github/workflows/decapod-validate.yml"
        raw = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        doc = load_yaml_via_ruby(rel_path)

        jobs = doc["jobs"]
        self.assertIn("rust", jobs)
        self.assertIn("decapod", jobs)

        # Rust checks remain unconditional
        rust_text = json.dumps(jobs["rust"])
        for cmd in [
            "cargo fmt --check",
            "cargo test",
            "cargo clippy --all-targets --all-features -- -D warnings",
        ]:
            self.assertIn(cmd, rust_text)

        # Pinned Decapod install from AGENTS.md via GitHub Release tarball + .sha256
        self.assertNotIn("cargo-binstall", raw)
        self.assertNotIn("cargo binstall", raw)

        # Never spoof CHANGE_EVENT=push on pull_request events
        self.assertNotIn("release_only == 'true' && 'push'", raw)
        self.assertNotIn("CHANGE_EVENT: push", raw)

        steps_by_name = {
            step.get("name"): step for step in jobs["decapod"]["steps"] if step.get("name")
        }

        classify_step = steps_by_name["Classify verified release-only PR"]
        self.assertEqual(classify_step.get("id"), "classify_release")
        classify_run = classify_step["run"]
        for required in [
            "release-plz-*",
            "release-please--*",
            'git diff --raw --no-renames "${CHANGE_BASE}..${CHANGE_HEAD}"',
            '"${new_mode}" != "100644"',
            '"${status}" == "M" && "${old_mode}" == "100644"',
            '"${status}" == "A" && "${old_mode}" == "000000"',
            "Cargo.toml|Cargo.lock|CHANGELOG.md",
        ]:
            self.assertIn(required, classify_run)

        verified_step = steps_by_name["Verified release-only PR (metadata-only diff)"]
        self.assertEqual(
            verified_step.get("if"),
            "steps.classify_release.outputs.release_only == 'true'",
        )
        for required in [
            ".decapod AGENTS.md CLAUDE.md GEMINI.md CODEX.md",
            'git diff --raw --no-renames "${CHANGE_BASE}..${CHANGE_HEAD}"',
        ]:
            self.assertIn(required, verified_step["run"])

        validate_step = steps_by_name["Decapod validation"]
        self.assertEqual(
            validate_step.get("if"),
            "steps.classify_release.outputs.release_only != 'true'",
        )
        self.assertEqual(validate_step["env"]["CHANGE_EVENT"], "${{ github.event_name }}")
        self.assertEqual(
            validate_step["env"]["DECAPOD_VALIDATE_SKIP_FINGERPRINT_GATES"],
            "${{ github.event_name == 'push' && '1' || '' }}",
        )
        self.assertIn("decapod validate --refresh-specs", validate_step["run"])

        for required in [
            "<!-- decapod-release:",
            "decapod-x86_64-unknown-linux-gnu.tar.xz",
            ".sha256",
            "sha256sum -c",
            "contains(github.event.pull_request.labels.*.name, 'release')",
        ]:
            self.assertIn(required, raw)


if __name__ == "__main__":
    unittest.main()
