#!/usr/bin/env python3
"""Regression tests for scripts/handoff-control-docs.py and sync-control-docs.yml."""

from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

try:
    import yaml
except ModuleNotFoundError:
    yaml = None

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "handoff-control-docs.py"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "sync-control-docs.yml"

SPEC = spec_from_file_location("handoff_control_docs", SCRIPT_PATH)
handoff = module_from_spec(SPEC)
SPEC.loader.exec_module(handoff)


INDEX_SCRIPT_STUB = """#!/usr/bin/env python3
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PAGES_DIR = ROOT / "docs" / "docs" / "controls"
INDEX_FILE = PAGES_DIR / "index.md"
METADATA_FILE = ROOT / "scripts" / "control_metadata.json"

parser = argparse.ArgumentParser()
parser.add_argument("--check", action="store_true")
args = parser.parse_args()

metadata = json.loads(METADATA_FILE.read_text(encoding="utf-8"))
cards = []
for page in sorted(PAGES_DIR.glob("c-*.md")):
    cid = page.stem.upper()
    if cid not in metadata:
        print(f"missing metadata for {cid}", file=sys.stderr)
        sys.exit(1)
    cards.append(f"{cid}:{metadata[cid]['category']}:{metadata[cid]['title']}")

expected = "# Controls\\n" + "\\n".join(cards) + "\\n"
current = INDEX_FILE.read_text(encoding="utf-8")
if args.check:
    sys.exit(0 if current == expected else 1)
INDEX_FILE.write_text(expected, encoding="utf-8")
"""


def make_website_fixture(base_dir: Path, metadata=None, pages=None, index_text="# Controls\n"):
    website = base_dir / "website"
    pages_dir = website / "docs" / "docs" / "controls"
    scripts_dir = website / "scripts"
    pages_dir.mkdir(parents=True, exist_ok=True)
    scripts_dir.mkdir(parents=True, exist_ok=True)
    (scripts_dir / "control_metadata.json").write_text(
        json.dumps(metadata or {}, indent=2) + "\n", encoding="utf-8"
    )
    (scripts_dir / "generate_control_index.py").write_text(
        INDEX_SCRIPT_STUB, encoding="utf-8"
    )
    (pages_dir / "index.md").write_text(index_text, encoding="utf-8")
    for slug, content in (pages or {}).items():
        (pages_dir / f"{slug}.md").write_text(content, encoding="utf-8")
    return website


def make_sample_plan(control_id="C-0327", slug="c-0327", title="Sample Control", category="container"):
    page = f"# {control_id} - {title}\n\n{handoff.BACK_LINK}\n\n## Severity\nMedium\n"
    entry = {"title": title, "category": category}
    return [(control_id, slug, page, entry)]


def init_bare_and_clone(base_dir: Path):
    remote = base_dir / "remote.git"
    subprocess.check_call(["git", "init", "--bare", "-b", "main", str(remote)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed = base_dir / "seed"
    subprocess.check_call(["git", "clone", str(remote), str(seed)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(["git", "-C", str(seed), "config", "user.name", "Test User"])
    subprocess.check_call(["git", "-C", str(seed), "config", "user.email", "test@example.com"])
    website = make_website_fixture(seed.parent)
    # Move fixture files into seed checkout and push main.
    for item in ("docs", "scripts"):
        shutil.copytree(website / item, seed / item, dirs_exist_ok=True)
    shutil.rmtree(website)
    subprocess.check_call(["git", "-C", str(seed), "add", "."])
    subprocess.check_call(["git", "-C", str(seed), "commit", "-m", "initial"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(["git", "-C", str(seed), "push", "-u", "origin", "main"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return remote, seed


class HandoffWebsiteTests(unittest.TestCase):
    def test_new_control_dry_run_and_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            website = make_website_fixture(Path(tmp))
            plan = make_sample_plan()

            dry = handoff.apply_website_handoff(website, plan, dry_run=True)
            self.assertEqual(dry["changed"], ["C-0327"])
            self.assertTrue(dry["index_updated"])
            self.assertFalse((website / "docs/docs/controls/c-0327.md").exists())
            self.assertEqual(
                json.loads((website / "scripts/control_metadata.json").read_text(encoding="utf-8")),
                {},
            )

            applied = handoff.apply_website_handoff(website, plan, dry_run=False)
            self.assertEqual(applied["pages_added"], ["C-0327"])
            self.assertEqual(applied["metadata_added"], ["C-0327"])
            self.assertTrue(applied["index_updated"])
            self.assertTrue((website / "docs/docs/controls/c-0327.md").is_file())
            self.assertIn(
                "C-0327:container:Sample Control",
                (website / "docs/docs/controls/index.md").read_text(encoding="utf-8"),
            )

    def test_repairs_existing_page_missing_metadata_preserving_edits(self):
        with tempfile.TemporaryDirectory() as tmp:
            editorial_page = "# C-0327 - Edited Title\n\nCustom maintainer notes.\n"
            website = make_website_fixture(
                Path(tmp),
                metadata={},
                pages={"c-0327": editorial_page},
            )
            plan = make_sample_plan()

            result = handoff.apply_website_handoff(website, plan, dry_run=False)
            self.assertEqual(result["pages_added"], [])
            self.assertEqual(result["metadata_added"], ["C-0327"])
            self.assertTrue(result["index_updated"])
            self.assertEqual(
                (website / "docs/docs/controls/c-0327.md").read_text(encoding="utf-8"),
                editorial_page,
            )
            metadata = json.loads((website / "scripts/control_metadata.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata["C-0327"], {"title": "Sample Control", "category": "container"})
            self.assertIn(
                "C-0327:container:Sample Control",
                (website / "docs/docs/controls/index.md").read_text(encoding="utf-8"),
            )

    def test_repairs_existing_metadata_missing_page_preserving_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            existing_meta = {"C-0327": {"title": "Custom Website Title", "category": "rbac"}}
            website = make_website_fixture(Path(tmp), metadata=existing_meta, pages={})
            plan = make_sample_plan()

            result = handoff.apply_website_handoff(website, plan, dry_run=False)
            self.assertEqual(result["pages_added"], ["C-0327"])
            self.assertEqual(result["metadata_added"], [])
            self.assertTrue(result["index_updated"])
            self.assertTrue((website / "docs/docs/controls/c-0327.md").is_file())
            metadata = json.loads((website / "scripts/control_metadata.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata, existing_meta)
            self.assertIn(
                "C-0327:rbac:Custom Website Title",
                (website / "docs/docs/controls/index.md").read_text(encoding="utf-8"),
            )

    def test_repairs_out_of_sync_index_when_page_and_metadata_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            editorial_page = "# C-0327 - Edited Title\n\nCustom notes.\n"
            existing_meta = {"C-0327": {"title": "Edited Title", "category": "container"}}
            website = make_website_fixture(
                Path(tmp),
                metadata=existing_meta,
                pages={"c-0327": editorial_page},
                index_text="# Controls\nstale\n",
            )
            plan = make_sample_plan()

            dry = handoff.apply_website_handoff(website, plan, dry_run=True)
            self.assertEqual(dry["changed"], [])
            self.assertTrue(dry["index_updated"])
            self.assertEqual((website / "docs/docs/controls/index.md").read_text(encoding="utf-8"), "# Controls\nstale\n")

            applied = handoff.apply_website_handoff(website, plan, dry_run=False)
            self.assertEqual(applied["changed"], [])
            self.assertTrue(applied["index_updated"])
            self.assertIn(
                "C-0327:container:Edited Title",
                (website / "docs/docs/controls/index.md").read_text(encoding="utf-8"),
            )

            noop = handoff.apply_website_handoff(website, plan, dry_run=False)
            self.assertEqual(noop["changed"], [])
            self.assertFalse(noop["index_updated"])

    def test_missing_index_generator_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            website = make_website_fixture(Path(tmp))
            (website / "scripts/generate_control_index.py").unlink()
            with self.assertRaises(SystemExit):
                handoff.apply_website_handoff(website, make_sample_plan(), dry_run=False)


class HandoffSourceRevisionTests(unittest.TestCase):
    def _make_historical_source(self, base_dir: Path, control_ids=("C-0327",), framework_name="CustomReleaseFramework"):
        source = base_dir / "source"
        (source / "controls").mkdir(parents=True)
        (source / "frameworks").mkdir(parents=True)
        shutil.copytree(REPO_ROOT / "rules", source / "rules")

        wanted = {cid.upper() for cid in control_ids}
        for path in sorted((REPO_ROOT / "controls").glob("*.json")):
            control = json.loads(path.read_text(encoding="utf-8"))
            if control.get("controlID", "").upper() in wanted:
                shutil.copy(path, source / "controls" / path.name)

        framework_payload = {
            "name": framework_name,
            "activeControls": [{"controlID": cid} for cid in sorted(wanted)],
        }
        (source / "frameworks" / "custom-release.json").write_text(
            json.dumps(framework_payload), encoding="utf-8"
        )
        return source

    def test_reads_control_data_from_historical_revision_without_handoff_or_category_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            source = self._make_historical_source(tmp_path, control_ids=("C-0327", "C-0001"))
            self.assertFalse((source / "scripts" / "handoff-control-docs.py").exists())
            self.assertFalse((source / "docs" / "control-categories.json").exists())

            out_dir = tmp_path / "out"
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--source-dir",
                    str(source),
                    "--all-categories",
                    "--output-dir",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            page = (out_dir / "docs" / "controls" / "c-0327.md").read_text(encoding="utf-8")
            self.assertIn("C-0327 - Kagent MCP server unauthenticated", page)
            self.assertIn("* CustomReleaseFramework", page)

            # Unmapped controls must still be rejected even when using the trusted fallback map.
            unmapped = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--source-dir",
                    str(source),
                    "--control-id",
                    "C-0001",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(unmapped.returncode, 0)
            self.assertIn("add an explicit category", unmapped.stderr)

    def test_renders_frameworks_from_source_revision_not_trusted_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = self._make_historical_source(
                Path(tmp), control_ids=("C-0327",), framework_name="IsolatedSourceOnlyFramework"
            )
            try:
                handoff.set_source_root(source)
                categories = handoff.load_categories()
                plan = handoff.build_plan(
                    ["C-0327"], categories, handoff.load_generator()
                )
            finally:
                handoff.set_source_root(REPO_ROOT)

            page = plan[0][2]
            self.assertIn("* IsolatedSourceOnlyFramework", page)
            self.assertNotIn("* AllControls", page)
            self.assertNotIn("* security", page)

    def test_missing_frameworks_dir_fails_explicitly(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = self._make_historical_source(Path(tmp), control_ids=("C-0327",))
            shutil.rmtree(source / "frameworks")
            try:
                handoff.set_source_root(source)
                categories = handoff.load_categories()
                with self.assertRaises(SystemExit) as ctx:
                    handoff.build_plan(
                        ["C-0327"], categories, handoff.load_generator()
                    )
            finally:
                handoff.set_source_root(REPO_ROOT)
            self.assertIn("frameworks directory not found", str(ctx.exception))


class HandoffPRRetryTests(unittest.TestCase):
    def _clone_fresh(self, remote: Path, dest: Path):
        subprocess.check_call(["git", "clone", str(remote), str(dest)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return dest

    def _run_with_mock_gh(self, gh_handler):
        real_run = subprocess.run

        def fake_run(cmd, *args, **kwargs):
            if cmd and cmd[0] == "gh":
                return gh_handler(cmd, **kwargs)
            return real_run(cmd, *args, **kwargs)

        return patch.object(handoff.subprocess, "run", side_effect=fake_run)

    def test_noop_when_nothing_staged(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)
            website = self._clone_fresh(remote, base / "w1")
            res = handoff.submit_website_pr(website, control_id="C-0327", source_sha="abcdef1234", run_id="10", run_attempt="1")
            self.assertIsNone(res)

    def test_overlapping_open_prs_and_retries_avoid_non_fast_forward(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)

            # First handoff opens a PR (remote branch remains open).
            w1 = self._clone_fresh(remote, base / "w1")
            handoff.apply_website_handoff(w1, make_sample_plan("C-0327", "c-0327"), dry_run=False)
            created_prs = []

            def ok_gh(cmd, **_kwargs):
                created_prs.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="https://github.com/kubescape/kubescape.io/pull/1\n", stderr="")

            with self._run_with_mock_gh(ok_gh):
                r1 = handoff.submit_website_pr(
                    w1, control_id=None, source_sha="1111111aaaaaaaa", source_ref="v2.0.39-rc.0",
                    run_id="500", run_attempt="1",
                )
            self.assertEqual(r1["branch"], "control-docs/batch-1111111-500-1")

            # Second overlapping batch handoff starts from main while first PR is still open.
            w2 = self._clone_fresh(remote, base / "w2")
            handoff.apply_website_handoff(w2, make_sample_plan("C-0328", "c-0328", "Second Control"), dry_run=False)
            with self._run_with_mock_gh(ok_gh):
                r2 = handoff.submit_website_pr(
                    w2, control_id=None, source_sha="2222222bbbbbbbb", source_ref="v2.0.40-rc.0",
                    run_id="501", run_attempt="1",
                )
            self.assertEqual(r2["branch"], "control-docs/batch-2222222-501-1")

            # Simulate push succeeding in an earlier attempt where cleanup didn't run,
            # then retrying with the exact same parameters (collision resolution) AND with attempt=2.
            w3 = self._clone_fresh(remote, base / "w3")
            handoff.apply_website_handoff(w3, make_sample_plan("C-0329", "c-0329", "Third Control"), dry_run=False)
            with self._run_with_mock_gh(ok_gh):
                r3 = handoff.submit_website_pr(
                    w3, control_id=None, source_sha="2222222bbbbbbbb", source_ref="v2.0.40-rc.0",
                    run_id="501", run_attempt="1",
                )
            self.assertEqual(r3["branch"], "control-docs/batch-2222222-501-1-2")

            w4 = self._clone_fresh(remote, base / "w4")
            handoff.apply_website_handoff(w4, make_sample_plan("C-0330", "c-0330", "Fourth Control"), dry_run=False)
            with self._run_with_mock_gh(ok_gh):
                r4 = handoff.submit_website_pr(
                    w4, control_id=None, source_sha="2222222bbbbbbbb", source_ref="v2.0.40-rc.0",
                    run_id="501", run_attempt="2",
                )
            self.assertEqual(r4["branch"], "control-docs/batch-2222222-501-2")
            self.assertEqual(len(created_prs), 4)

    def test_failed_pr_creation_cleans_up_pushed_branch(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)
            w1 = self._clone_fresh(remote, base / "w1")
            handoff.apply_website_handoff(w1, make_sample_plan("C-0327", "c-0327"), dry_run=False)

            def failing_gh(cmd, **_kwargs):
                if cmd[:3] == ["gh", "pr", "list"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="[]\n", stderr="")
                raise subprocess.CalledProcessError(1, cmd, stderr="API timeout")

            with self._run_with_mock_gh(failing_gh):
                with self.assertRaises(subprocess.CalledProcessError):
                    handoff.submit_website_pr(
                        w1, control_id="C-0327", source_sha="abcdef1234", run_id="600", run_attempt="1",
                    )

            branches = handoff.list_remote_branches(w1, "control-docs/")
            self.assertEqual(branches, set())

            # Retrying in the same checkout must still submit the pending changes.
            def ok_gh(cmd, **_kwargs):
                return subprocess.CompletedProcess(cmd, 0, stdout="https://github.com/kubescape/kubescape.io/pull/2\n", stderr="")

            with self._run_with_mock_gh(ok_gh):
                retry = handoff.submit_website_pr(
                    w1, control_id="C-0327", source_sha="abcdef1234", run_id="600", run_attempt="2",
                )
            self.assertEqual(retry["branch"], "control-docs/c-0327-abcdef1-600-2")
            self.assertEqual(retry["pr_url"], "https://github.com/kubescape/kubescape.io/pull/2")
            self.assertEqual(
                handoff.list_remote_branches(w1, "control-docs/"),
                {
                    "control-docs/c-0327-abcdef1-600-2",
                    "control-docs/c-0327-abcdef1-600-2-lock",
                },
            )

    def test_reconciles_existing_pr_when_create_errors_on_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)
            w1 = self._clone_fresh(remote, base / "w1")
            handoff.apply_website_handoff(w1, make_sample_plan("C-0327", "c-0327"), dry_run=False)
            pr_url = "https://github.com/kubescape/kubescape.io/pull/77"

            def flaky_gh(cmd, **_kwargs):
                if cmd[:3] == ["gh", "pr", "list"]:
                    head_sha = subprocess.check_output(
                        ["git", "-C", str(w1), "rev-parse", "HEAD"], text=True
                    ).strip()
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps([{"url": pr_url, "headRefOid": head_sha}]), stderr=""
                    )
                raise subprocess.CalledProcessError(1, cmd, stderr="client timeout after accept")

            with self._run_with_mock_gh(flaky_gh):
                result = handoff.submit_website_pr(
                    w1, control_id="C-0327", source_sha="abcdef1234", run_id="601", run_attempt="1",
                )

            self.assertEqual(result["branch"], "control-docs/c-0327-abcdef1-601-1")
            self.assertEqual(result["pr_url"], pr_url)
            self.assertEqual(
                handoff.list_remote_branches(w1, "control-docs/"),
                {
                    "control-docs/c-0327-abcdef1-601-1",
                    "control-docs/c-0327-abcdef1-601-1-lock",
                },
            )

    def test_does_not_reconcile_mismatched_open_pr_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)
            w1 = self._clone_fresh(remote, base / "w1")
            handoff.apply_website_handoff(w1, make_sample_plan("C-0327", "c-0327"), dry_run=False)

            def mismatched_gh(cmd, **_kwargs):
                if cmd[:3] == ["gh", "pr", "list"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps([{"url": "https://github.com/kubescape/kubescape.io/pull/12", "headRefOid": "0" * 40}]),
                        stderr="",
                    )
                raise subprocess.CalledProcessError(1, cmd, stderr="client timeout")

            with self._run_with_mock_gh(mismatched_gh):
                with self.assertRaises(subprocess.CalledProcessError):
                    handoff.submit_website_pr(
                        w1, control_id="C-0327", source_sha="abcdef1234", run_id="604", run_attempt="1",
                    )

            # Fail safe: leave remote refs intact instead of returning or deleting a mismatched PR.
            self.assertEqual(
                handoff.list_remote_branches(w1, "control-docs/"),
                {
                    "control-docs/c-0327-abcdef1-604-1",
                    "control-docs/c-0327-abcdef1-604-1-lock",
                },
            )

    def test_cleanup_locks_rejects_dry_run(self):
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "handoff-control-docs.py"),
                "--cleanup-locks",
                "--dry-run",
                "--website-dir",
                str(REPO_ROOT),
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot be combined", proc.stderr)

    def test_cleanup_orphaned_locks_removes_only_deleted_proposal_locks(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)
            w1 = self._clone_fresh(remote, base / "w1")
            handoff.apply_website_handoff(w1, make_sample_plan("C-0327", "c-0327"), dry_run=False)

            def ok_gh(cmd, **_kwargs):
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="https://github.com/kubescape/kubescape.io/pull/88\n", stderr=""
                )

            with self._run_with_mock_gh(ok_gh):
                res = handoff.submit_website_pr(
                    w1, control_id="C-0327", source_sha="abcdef1234", run_id="603", run_attempt="1",
                )

            branch = res["branch"]
            lock = branch + "-lock"

            # While proposal branch exists, its lock must remain.
            self.assertEqual(handoff.cleanup_orphaned_locks(w1), [])
            self.assertEqual(handoff.list_remote_branches(w1, "control-docs/"), {branch, lock})

            # Once proposal branch is deleted on remote, its orphaned lock is removed.
            subprocess.check_call(
                ["git", "-C", str(w1), "push", "origin", f":refs/heads/{branch}"],
                stderr=subprocess.DEVNULL,
            )
            self.assertEqual(handoff.cleanup_orphaned_locks(w1), [lock])
            self.assertEqual(handoff.list_remote_branches(w1, "control-docs/"), set())

    def test_failed_reconciliation_leaves_remote_refs_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)
            w1 = self._clone_fresh(remote, base / "w1")
            handoff.apply_website_handoff(w1, make_sample_plan("C-0327", "c-0327"), dry_run=False)

            def failing_gh(cmd, **_kwargs):
                raise subprocess.CalledProcessError(1, cmd, stderr="GitHub unavailable")

            with self._run_with_mock_gh(failing_gh):
                with self.assertRaises(subprocess.CalledProcessError):
                    handoff.submit_website_pr(
                        w1, control_id="C-0327", source_sha="abcdef1234", run_id="602", run_attempt="1",
                    )

            self.assertEqual(
                handoff.list_remote_branches(w1, "control-docs/"),
                {
                    "control-docs/c-0327-abcdef1-602-1",
                    "control-docs/c-0327-abcdef1-602-1-lock",
                },
            )

    def test_failed_push_restores_same_checkout_for_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)
            w1 = self._clone_fresh(remote, base / "w1")
            handoff.apply_website_handoff(w1, make_sample_plan("C-0327", "c-0327"), dry_run=False)

            real_run = subprocess.run
            fail_push = {"active": True}

            def flaky_run(cmd, *args, **kwargs):
                if cmd and cmd[0] == "gh":
                    return subprocess.CompletedProcess(cmd, 0, stdout="https://github.com/kubescape/kubescape.io/pull/3\n", stderr="")
                if fail_push["active"] and cmd[:4] == ["git", "-C", str(w1), "push"] and "--delete" not in cmd:
                    fail_push["active"] = False
                    raise subprocess.CalledProcessError(1, cmd, stderr="network error")
                return real_run(cmd, *args, **kwargs)

            with patch.object(handoff.subprocess, "run", side_effect=flaky_run):
                with self.assertRaises(subprocess.CalledProcessError):
                    handoff.submit_website_pr(
                        w1, control_id="C-0327", source_sha="abcdef1234", run_id="700", run_attempt="1",
                    )
                retry = handoff.submit_website_pr(
                    w1, control_id="C-0327", source_sha="abcdef1234", run_id="700", run_attempt="2",
                )
            self.assertEqual(retry["branch"], "control-docs/c-0327-abcdef1-700-2")
            self.assertEqual(retry["pr_url"], "https://github.com/kubescape/kubescape.io/pull/3")

    def test_identical_commit_collision_cannot_delete_first_submission_branch(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)
            dates = {
                "GIT_AUTHOR_NAME": "Regolibrary Bot",
                "GIT_AUTHOR_EMAIL": "regolibrary-bot@users.noreply.github.com",
                "GIT_COMMITTER_NAME": "Regolibrary Bot",
                "GIT_COMMITTER_EMAIL": "regolibrary-bot@users.noreply.github.com",
                "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+00:00",
                "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+00:00",
            }

            def ok_gh(cmd, **_kwargs):
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="https://github.com/kubescape/kubescape.io/pull/20\n", stderr=""
                )

            w_a = self._clone_fresh(remote, base / "wa")
            handoff.apply_website_handoff(w_a, make_sample_plan("C-0327", "c-0327"), dry_run=False)
            with patch.dict(os.environ, dates), self._run_with_mock_gh(ok_gh):
                r_a = handoff.submit_website_pr(w_a, control_id="C-0327")

            w_b = self._clone_fresh(remote, base / "wb")
            handoff.apply_website_handoff(w_b, make_sample_plan("C-0327", "c-0327"), dry_run=False)
            gh_calls = []

            def fail_gh(cmd, **_kwargs):
                gh_calls.append(cmd)
                raise subprocess.CalledProcessError(1, cmd, stderr="API timeout")

            with patch.dict(os.environ, dates), patch.object(
                handoff, "choose_unique_branch", return_value=r_a["branch"]
            ), self._run_with_mock_gh(fail_gh):
                with self.assertRaises(subprocess.CalledProcessError):
                    handoff.submit_website_pr(w_b, control_id="C-0327")

            self.assertEqual(gh_calls, [])
            self.assertIn(r_a["branch"], handoff.list_remote_branches(w_a, "control-docs/"))

    def test_rejected_push_does_not_delete_other_submissions_branch(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)

            # Submission A pushes branch control-docs/c-0327-local-local first.
            w_a = self._clone_fresh(remote, base / "wa")
            handoff.apply_website_handoff(w_a, make_sample_plan("C-0327", "c-0327"), dry_run=False)
            with self._run_with_mock_gh(
                lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout="https://github.com/kubescape/kubescape.io/pull/10\n", stderr="")
            ):
                r_a = handoff.submit_website_pr(w_a, control_id="C-0327")
            self.assertEqual(r_a["branch"], "control-docs/c-0327-local-local")

            # Simulate a concurrent submission B that selected the same branch before A pushed.
            w_b = self._clone_fresh(remote, base / "wb")
            handoff.apply_website_handoff(w_b, make_sample_plan("C-0328", "c-0328", "Other"), dry_run=False)
            with patch.object(handoff, "choose_unique_branch", return_value=r_a["branch"]):
                with self.assertRaises(subprocess.CalledProcessError):
                    handoff.submit_website_pr(w_b, control_id="C-0327")

            # Submission A's branch must still exist on the remote.
            self.assertIn(r_a["branch"], handoff.list_remote_branches(w_a, "control-docs/"))

    def test_failed_lock_creation_restores_same_checkout_for_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)
            w1 = self._clone_fresh(remote, base / "w1")
            handoff.apply_website_handoff(w1, make_sample_plan("C-0327", "c-0327"), dry_run=False)

            real_create_lock = handoff.create_local_lock_ref
            fail_lock = {"active": True}

            def flaky_lock(website_dir):
                if fail_lock["active"]:
                    fail_lock["active"] = False
                    raise subprocess.CalledProcessError(1, ["git", "update-ref"], stderr="lock failed")
                return real_create_lock(website_dir)

            def ok_gh(cmd, **_kwargs):
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="https://github.com/kubescape/kubescape.io/pull/4\n", stderr=""
                )

            with patch.object(handoff, "create_local_lock_ref", side_effect=flaky_lock), \
                 self._run_with_mock_gh(ok_gh):
                with self.assertRaises(subprocess.CalledProcessError):
                    handoff.submit_website_pr(
                        w1, control_id="C-0327", source_sha="abcdef1234", run_id="800", run_attempt="1",
                    )

                current_branch = subprocess.check_output(
                    ["git", "-C", str(w1), "rev-parse", "--abbrev-ref", "HEAD"], text=True
                ).strip()
                self.assertEqual(current_branch, "main")

                retry = handoff.submit_website_pr(
                    w1, control_id="C-0327", source_sha="abcdef1234", run_id="800", run_attempt="2",
                )

            self.assertEqual(retry["branch"], "control-docs/c-0327-abcdef1-800-2")
            self.assertEqual(retry["pr_url"], "https://github.com/kubescape/kubescape.io/pull/4")


class SyncWorkflowTests(unittest.TestCase):
    def _load_workflow(self):
        if yaml is not None:
            return yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
        out = subprocess.check_output(
            [
                "ruby",
                "-ryaml",
                "-rjson",
                "-e",
                "puts JSON.generate(YAML.load_file(ARGV[0]))",
                str(WORKFLOW_PATH),
            ],
            text=True,
        )
        return json.loads(out)

    def test_workflow_accepts_tag_releases_and_checks_out_release_sha(self):
        workflow = self._load_workflow()
        # YAML 1.1 parsers load unquoted `on:` as boolean True ("true" in JSON).
        triggers = workflow.get("on", workflow.get(True, workflow.get("true")))
        workflow_run = triggers["workflow_run"]
        self.assertNotIn("branches", workflow_run)
        self.assertEqual(workflow_run["types"], ["completed"])

        job = workflow["jobs"]["prepare"]
        self.assertIn("github.event.workflow_run.conclusion == 'success'", job["if"])
        self.assertNotIn("github.event.workflow_run.head_branch", job["if"])

        steps = job["steps"]
        refs = [step.get("with", {}).get("ref", "") for step in steps]
        self.assertTrue(any("github.event.workflow_run.head_sha" in ref for ref in refs))


    def test_workflow_isolates_generation_from_credential_and_supports_branch_releases(self):
        workflow = self._load_workflow()
        jobs = workflow["jobs"]
        prepare = jobs["prepare"]
        publish = jobs["publish"]

        self.assertNotIn("github.event.workflow_run.head_branch", prepare["if"])
        prepare_text = json.dumps(prepare)
        self.assertIn("github.event.workflow_run.head_sha", prepare_text)
        self.assertIn("--source-dir", prepare_text)
        self.assertNotIn("GH_PERSONAL_ACCESS_TOKEN", prepare_text)

        publish_text = json.dumps(publish)
        self.assertIn("GH_PERSONAL_ACCESS_TOKEN", publish_text)
        self.assertIn("--submit-pr-only", publish_text)
        self.assertNotIn("--all-categories", publish_text)

        step_names = [step.get("name") for step in publish["steps"]]
        self.assertIn("Validate prepared website changes", step_names)
        self.assertIn("Apply prepared website changes", step_names)
        self.assertLess(
            step_names.index("Validate prepared website changes"),
            step_names.index("Apply prepared website changes"),
        )
        validate_step = next(
            step for step in publish["steps"]
            if step.get("name") == "Validate prepared website changes"
        )
        self.assertIn("--validate-patch artifacts/control-docs.patch", validate_step["run"])

        apply_steps = [
            step for step in publish["steps"]
            if step.get("name") == "Apply prepared website changes"
        ]
        self.assertEqual(len(apply_steps), 1)
        apply_run = apply_steps[0]["run"]
        self.assertIn("git -C website apply --check --index ../artifacts/control-docs.patch", apply_run)
        self.assertIn("git -C website apply --index ../artifacts/control-docs.patch", apply_run)
        self.assertNotIn("--binary", apply_run)

        prepare_run = next(
            step["run"] for step in prepare["steps"]
            if step.get("name") == "Prepare website changes"
        )
        self.assertNotIn("--binary", prepare_run)
        self.assertIn("diff --cached --no-ext-diff --no-textconv", prepare_run)

    def test_prepare_to_publish_workflow_path_with_historical_source(self):
        workflow = self._load_workflow()
        validate_cmd = next(
            step["run"].strip()
            for step in workflow["jobs"]["publish"]["steps"]
            if step.get("name") == "Validate prepared website changes"
        )
        apply_cmd = next(
            step["run"].strip()
            for step in workflow["jobs"]["publish"]["steps"]
            if step.get("name") == "Apply prepared website changes"
        )

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, _ = init_bare_and_clone(base)

            # Prepare job workspace: trusted/, source/ (lacking helper & category map), website/.
            prepare_ws = base / "prepare_ws"
            prepare_trusted = prepare_ws / "trusted"
            prepare_trusted.mkdir(parents=True)
            shutil.copytree(REPO_ROOT / "scripts", prepare_trusted / "scripts")
            shutil.copytree(REPO_ROOT / "docs", prepare_trusted / "docs")

            source = prepare_ws / "source"
            (source / "controls").mkdir(parents=True)
            (source / "frameworks").mkdir(parents=True)
            shutil.copytree(REPO_ROOT / "rules", source / "rules")
            for path in sorted((REPO_ROOT / "controls").glob("*.json")):
                control = json.loads(path.read_text(encoding="utf-8"))
                if control.get("controlID", "").upper() == "C-0327":
                    shutil.copy(path, source / "controls" / path.name)
            (source / "frameworks" / "release-fw.json").write_text(
                json.dumps({"name": "HistoricalReleaseFramework", "activeControls": [{"controlID": "C-0327"}]}),
                encoding="utf-8",
            )

            prepare_website = prepare_ws / "website"
            subprocess.check_call(
                ["git", "clone", str(remote), str(prepare_website)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

            subprocess.check_call(
                [
                    sys.executable,
                    "scripts/handoff-control-docs.py",
                    "--source-dir",
                    "../source",
                    "--website-dir",
                    "../website",
                    "--all-categories",
                ],
                cwd=str(prepare_trusted),
                stdout=subprocess.DEVNULL,
            )
            subprocess.check_call(
                ["git", "-C", "../website", "add", "--", *handoff.WEBSITE_STAGE_PATHS],
                cwd=str(prepare_trusted),
            )
            patch_bytes = subprocess.check_output(
                ["git", "-C", "../website", "diff", "--cached", "--no-ext-diff", "--no-textconv"],
                cwd=str(prepare_trusted),
            )
            self.assertTrue(patch_bytes)
            (prepare_ws / "control-docs.patch").write_bytes(patch_bytes)

            # Publish job workspace: fresh trusted/, fresh website/, artifacts/control-docs.patch.
            publish_ws = base / "publish_ws"
            publish_trusted = publish_ws / "trusted"
            publish_trusted.mkdir(parents=True)
            shutil.copytree(REPO_ROOT / "scripts", publish_trusted / "scripts")
            shutil.copytree(REPO_ROOT / "docs", publish_trusted / "docs")

            publish_website = publish_ws / "website"
            subprocess.check_call(
                ["git", "clone", str(remote), str(publish_website)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            artifacts_dir = publish_ws / "artifacts"
            artifacts_dir.mkdir(parents=True)
            shutil.copy(prepare_ws / "control-docs.patch", artifacts_dir / "control-docs.patch")

            # Execute the exact validate + apply workflow commands from publish_ws.
            subprocess.check_call(["bash", "-c", validate_cmd], cwd=str(publish_ws))
            subprocess.check_call(["bash", "-c", apply_cmd], cwd=str(publish_ws))

            # Fake `gh` binary on PATH to exercise `--submit-pr-only` via CLI.
            fake_bin = base / "bin"
            fake_bin.mkdir()
            gh_log = base / "gh_args.txt"
            fake_gh = fake_bin / "gh"
            fake_gh.write_text(
                f"#!/usr/bin/env python3\n"
                f"import sys\n"
                f"open({str(gh_log)!r}, 'w').write(' '.join(sys.argv[1:]))\n"
                f"print('https://github.com/kubescape/kubescape.io/pull/99')\n",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]
            env["SOURCE_SHA"] = "bcec573eba61684fe5adf0272ff234edba43641d"
            env["SOURCE_REF"] = "v2.0.38"
            env["RUN_ID"] = "900"
            env["RUN_ATTEMPT"] = "1"
            subprocess.check_call(
                [
                    sys.executable,
                    "trusted/scripts/handoff-control-docs.py",
                    "--website-dir",
                    "website",
                    "--submit-pr-only",
                ],
                cwd=str(publish_ws),
                env=env,
                stdout=subprocess.DEVNULL,
            )

            expected_branch = "control-docs/batch-bcec573-900-1"
            self.assertIn(expected_branch, handoff.list_remote_branches(publish_website, "control-docs/"))
            pushed_page = subprocess.check_output(
                ["git", "-C", str(remote), "show", f"{expected_branch}:docs/docs/controls/c-0327.md"],
                text=True,
            )
            self.assertIn("* HistoricalReleaseFramework", pushed_page)
            self.assertIn(handoff.BACK_LINK, pushed_page)
            pushed_index = subprocess.check_output(
                ["git", "-C", str(remote), "show", f"{expected_branch}:docs/docs/controls/index.md"],
                text=True,
            )
            self.assertIn("C-0327:container:Kagent MCP server unauthenticated", pushed_index)
            self.assertIn(f"--head {expected_branch}", gh_log.read_text(encoding="utf-8"))

    def test_submit_pr_prepares_and_submits_from_clean_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, website = init_bare_and_clone(base)

            fake_bin = base / "bin"
            fake_bin.mkdir()
            gh_log = base / "gh_args.txt"
            fake_gh = fake_bin / "gh"
            fake_gh.write_text(
                f"#!/usr/bin/env python3\n"
                f"import sys\n"
                f"open({str(gh_log)!r}, 'w').write(' '.join(sys.argv[1:]))\n"
                f"print('https://github.com/kubescape/kubescape.io/pull/100')\n",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]
            env["SOURCE_SHA"] = "1234567890abcdef1234567890abcdef12345678"
            env["SOURCE_REF"] = "master"
            env["RUN_ID"] = "901"
            env["RUN_ATTEMPT"] = "1"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "handoff-control-docs.py"),
                    "--control-id",
                    "C-0327",
                    "--website-dir",
                    str(website),
                    "--submit-pr",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn("No new control pages to hand off", proc.stdout)

            expected_branch = "control-docs/c-0327-1234567-901-1"
            self.assertIn(expected_branch, handoff.list_remote_branches(website, "control-docs/"))
            pushed_page = subprocess.check_output(
                ["git", "-C", str(remote), "show", f"{expected_branch}:docs/docs/controls/c-0327.md"],
                text=True,
            )
            self.assertIn(handoff.BACK_LINK, pushed_page)
            pushed_meta = json.loads(
                subprocess.check_output(
                    ["git", "-C", str(remote), "show", f"{expected_branch}:scripts/control_metadata.json"],
                    text=True,
                )
            )
            self.assertIn("C-0327", pushed_meta)
            pushed_index = subprocess.check_output(
                ["git", "-C", str(remote), "show", f"{expected_branch}:docs/docs/controls/index.md"],
                text=True,
            )
            self.assertIn("C-0327:container:Kagent MCP server unauthenticated", pushed_index)
            self.assertIn(f"--head {expected_branch}", gh_log.read_text(encoding="utf-8"))


class PatchValidationTests(unittest.TestCase):
    def _write_patch(self, tmp: Path, content: str) -> Path:
        patch = tmp / "control-docs.patch"
        patch.write_text(content, encoding="utf-8")
        return patch

    def test_accepts_valid_handoff_patch(self):
        with tempfile.TemporaryDirectory() as tmp:
            patch = self._write_patch(
                Path(tmp),
                "\n".join([
                    "diff --git a/docs/docs/controls/c-0327.md b/docs/docs/controls/c-0327.md",
                    "new file mode 100644",
                    "index 0000000..1111111",
                    "--- /dev/null",
                    "+++ b/docs/docs/controls/c-0327.md",
                    "@@ -0,0 +1,2 @@",
                    "+# C-0327",
                    "+Hello",
                    "diff --git a/docs/docs/controls/index.md b/docs/docs/controls/index.md",
                    "index 1111111..2222222 100644",
                    "--- a/docs/docs/controls/index.md",
                    "+++ b/docs/docs/controls/index.md",
                    "@@ -1 +1,2 @@",
                    " existing",
                    "+C-0327:container:Example",
                    "diff --git a/scripts/control_metadata.json b/scripts/control_metadata.json",
                    "index 1111111..2222222 100644",
                    "--- a/scripts/control_metadata.json",
                    "+++ b/scripts/control_metadata.json",
                    "@@ -1 +1,2 @@",
                    " {",
                    "+  \"C-0327\": {}",
                    "",
                ]),
            )
            self.assertEqual(
                handoff.validate_patch(patch),
                [
                    "docs/docs/controls/c-0327.md",
                    "docs/docs/controls/index.md",
                    "scripts/control_metadata.json",
                ],
            )

    def test_rejects_disallowed_paths_and_patch_types(self):
        cases = {
            "empty": "",
            "out_of_scope": "\n".join([
                "diff --git a/.github/workflows/evil.yml b/.github/workflows/evil.yml",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/.github/workflows/evil.yml",
                "@@ -0,0 +1 @@",
                "+name: evil",
            ]),
            "traversal": "\n".join([
                "diff --git a/docs/docs/controls/../../evil.md b/docs/docs/controls/../../evil.md",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/docs/docs/controls/../../evil.md",
                "@@ -0,0 +1 @@",
                "+evil",
            ]),
            "modify_existing_control": "\n".join([
                "diff --git a/docs/docs/controls/c-0001.md b/docs/docs/controls/c-0001.md",
                "index 1111111..2222222 100644",
                "--- a/docs/docs/controls/c-0001.md",
                "+++ b/docs/docs/controls/c-0001.md",
                "@@ -1 +1 @@",
                "-old",
                "+new",
            ]),
            "delete_file": "\n".join([
                "diff --git a/docs/docs/controls/c-0001.md b/docs/docs/controls/c-0001.md",
                "deleted file mode 100644",
                "--- a/docs/docs/controls/c-0001.md",
                "+++ /dev/null",
                "@@ -1 +0,0 @@",
                "-old",
            ]),
            "symlink_mode": "\n".join([
                "diff --git a/docs/docs/controls/c-0327.md b/docs/docs/controls/c-0327.md",
                "new file mode 120000",
                "--- /dev/null",
                "+++ b/docs/docs/controls/c-0327.md",
                "@@ -0,0 +1 @@",
                "+/etc/passwd",
            ]),
            "executable_mode": "\n".join([
                "diff --git a/docs/docs/controls/c-0327.md b/docs/docs/controls/c-0327.md",
                "new file mode 100755",
                "--- /dev/null",
                "+++ b/docs/docs/controls/c-0327.md",
                "@@ -0,0 +1 @@",
                "+#!/bin/sh",
            ]),
            "rename": "\n".join([
                "diff --git a/docs/docs/controls/c-0327.md b/docs/docs/controls/c-0327.md",
                "rename from docs/docs/controls/c-0001.md",
                "rename to docs/docs/controls/c-0327.md",
            ]),
            "binary": "\n".join([
                "diff --git a/docs/docs/controls/c-0327.md b/docs/docs/controls/c-0327.md",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/docs/docs/controls/c-0327.md",
                "GIT binary patch",
                "literal 4",
            ]),
            "new_metadata_file": "\n".join([
                "diff --git a/scripts/control_metadata.json b/scripts/control_metadata.json",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/scripts/control_metadata.json",
                "@@ -0,0 +1 @@",
                "+{}",
            ]),
            "appended_traditional_diff": "\n".join([
                "diff --git a/docs/docs/controls/c-0327.md b/docs/docs/controls/c-0327.md",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/docs/docs/controls/c-0327.md",
                "@@ -0,0 +1 @@",
                "+# C-0327",
                "--- /dev/null",
                "+++ b/outside.txt",
                "@@ -0,0 +1 @@",
                "+pwned",
            ]),
            "truncated_hunk": "\n".join([
                "diff --git a/docs/docs/controls/c-0327.md b/docs/docs/controls/c-0327.md",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/docs/docs/controls/c-0327.md",
                "@@ -0,0 +1,2 @@",
                "+# C-0327",
            ]),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in cases.items():
                with self.subTest(case=name):
                    patch = self._write_patch(Path(tmp), content)
                    with self.assertRaises(SystemExit):
                        handoff.validate_patch(patch)

    def test_accepts_unicode_line_separators_inside_hunk_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            patch = self._write_patch(
                Path(tmp),
                "\n".join([
                    "diff --git a/docs/docs/controls/c-0327.md b/docs/docs/controls/c-0327.md",
                    "new file mode 100644",
                    "index 0000000..1111111",
                    "--- /dev/null",
                    "+++ b/docs/docs/controls/c-0327.md",
                    "@@ -0,0 +1,2 @@",
                    "+# C-0327\u2028subtitle",
                    "+body\x0cpage",
                    "",
                ]),
            )
            self.assertEqual(handoff.validate_patch(patch), ["docs/docs/controls/c-0327.md"])


if __name__ == "__main__":
    unittest.main()
