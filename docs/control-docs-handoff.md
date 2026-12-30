# Control documentation handoff

Regolibrary generates control reference pages with `scripts/mk-generator.py`. The
kubescape.io website keeps edited copies of those pages under
`docs/docs/controls/`, so the handoff must preserve existing editorial content
and only add missing artifacts.

`scripts/handoff-control-docs.py` performs that handoff. It:

- renders the page from the control JSON and rule metadata;
- adds the website's `[← Back to all controls](index.md)` link;
- reads the control's explorer category from `docs/control-categories.json`
  (one of `container`, `rbac`, `network`, `cluster`) and writes the
  `scripts/control_metadata.json` entry required by the website index
  generator;
- preserves existing website pages and metadata entries while repairing any
  missing page, missing metadata entry, or out-of-sync explorer index;
- regenerates and verifies the website's control explorer cards.

The `Sync new control docs to kubescape.io` workflow runs after any successful
release workflow run (tag-driven RC releases and branch dispatches) and also
supports manual `workflow_dispatch` with an optional `control_id` input for a
single-control handoff. It reads control data (controls, rules, and frameworks)
from the released `head_sha` while running the trusted handoff implementation
from the default branch, and falls back to the trusted
`docs/control-categories.json` when a historical release predates that file, so
older releases are still handoff-able. Website generation
runs in a separate job with no credential; only a prepared patch and a fresh
trusted checkout are passed to the PAT-bearing publisher. It pushes a unique
branch per handoff/retry and opens a PR in `kubescape/kubescape.io` using
`GH_PERSONAL_ACCESS_TOKEN`.

## Dry run

Clone the website and run the handoff without writing to it:

```sh
git clone --depth 1 https://github.com/kubescape/kubescape.io.git /tmp/kubescape.io
python3 scripts/handoff-control-docs.py --control-id C-0327 \
  --website-dir /tmp/kubescape.io --output-dir /tmp/control-docs-handoff --dry-run
```

The generated page lands in
`/tmp/control-docs-handoff/docs/controls/c-0327.md` and the metadata entry in
`/tmp/control-docs-handoff/control_metadata_snippet.json`. The dry run prints
the website PR plan. Drop `--dry-run` to apply the change to the website
checkout and regenerate its explorer index.

To add a new control to the handoff, add its ID and explicit category to
`docs/control-categories.json` in the same PR that adds the control.

## Operational safety and recovery

- **Reservation locks (`-lock`):** Each publisher atomically pushes both the
  proposal branch (`control-docs/...`) and a matching unique `<branch>-lock` ref.
  The `<branch>-lock` ref is intentionally retained while `<branch>` exists on
  `origin` because `git push` returns exit code `0` (`Everything up-to-date`) on
  an identical commit SHA, making the unique lock SHA the ownership guard against
  concurrent publishers. Once a PR's proposal branch has been deleted (after
  merge or close), run
  `python3 scripts/handoff-control-docs.py --website-dir <kubescape.io> --cleanup-locks`
  to remove orphaned `-lock` refs safely via `--force-with-lease`.
- **PR creation reconciliation:** If `gh pr create` fails on the client after
  pushing, the publisher checks `gh pr list --head <branch> --state open --json url,headRefOid`
  before deleting remote refs. Only an open PR whose `headRefOid` matches the
  pushed commit is reconciled (preserving both `<branch>` and `<branch>-lock`
  and returning its URL). If no open PR exists, both refs are deleted
  atomically with `--force-with-lease`. If reconciliation fails or returns a
  mismatched commit, remote refs are left untouched so a live PR is never
  orphaned.
- **Patch validation:** Before `publish` applies the artifact from `prepare`,
  `scripts/handoff-control-docs.py --validate-patch` enforces plain UTF-8 text
  diffs with mode `100644` only (no binaries, symlinks, submodules, mode
  changes, renames, copies, or deletions) restricted to:
  - newly added `docs/docs/controls/<slug>.md` pages (existing control pages
    cannot be modified);
  - `docs/docs/controls/index.md` (added or modified);
  - `scripts/control_metadata.json` (modified only).
- **Website drift between `prepare` and `publish`:** If intervening changes
  to `kubescape/kubescape.io` prevent the prepared patch from applying cleanly,
  `git apply --check --index` fails with an error and stops publication. Re-run
  `Sync new control docs to kubescape.io` via `workflow_dispatch` so a fresh
  patch is prepared against the updated website checkout.
