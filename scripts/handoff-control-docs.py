#!/usr/bin/env python3
"""Prepare control pages and explorer metadata for the kubescape.io handoff.

The website's index generator requires an explicit category for every control
page. Categories are maintained in docs/control-categories.json; existing
website pages and metadata entries are preserved, while missing artifacts and
out-of-sync explorer indexes are repaired on handoff or retry.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

REPO_ROOT = Path(__file__).resolve().parents[1]
# Control data can come from a release commit that predates this helper; the
# executable itself always comes from a trusted revision.
SOURCE_ROOT = REPO_ROOT
TRUSTED_CATEGORIES_FILE = REPO_ROOT / 'docs' / 'control-categories.json'
CATEGORIES_FILE = SOURCE_ROOT / 'docs' / 'control-categories.json'
ALLOWED_CATEGORIES = {'container', 'rbac', 'network', 'cluster'}
BACK_LINK = '[← Back to all controls](index.md)'
WEBSITE_STAGE_PATHS = (
    'docs/docs/controls',
    'scripts/control_metadata.json',
    'docs/docs/controls/index.md',
)
PR_TITLE = 'docs(controls): sync new control pages from regolibrary'


def load_generator():
    spec = importlib.util.spec_from_file_location(
        'mk_generator', REPO_ROOT / 'scripts' / 'mk-generator.py'
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def find_control(control_id):
    controls_dir = SOURCE_ROOT / 'controls'
    if not controls_dir.is_dir():
        raise SystemExit('controls directory not found in %s' % SOURCE_ROOT)
    for path in sorted(controls_dir.glob('*.json')):
        control = json.loads(path.read_text(encoding='utf-8'))
        if control.get('controlID', '').upper() == control_id.upper():
            return control
    raise SystemExit('control %s not found in %s' % (control_id, controls_dir))


def attach_rules(control):
    control['rules'] = []
    rules_root = SOURCE_ROOT / 'rules'
    if not rules_root.is_dir():
        raise SystemExit('rules directory not found in %s' % SOURCE_ROOT)
    for rule_directory_name in os.listdir(rules_root):
        rule_metadata = rules_root / rule_directory_name / 'rule.metadata.json'
        if rule_metadata.is_file():
            rule = json.loads(rule_metadata.read_text(encoding='utf-8'))
            if rule['name'] in control.get('rulesNames', []):
                control['rules'].append(rule)
    return control


def render_page(generator, control):
    if not (SOURCE_ROOT / 'frameworks').is_dir():
        raise SystemExit('frameworks directory not found in %s' % SOURCE_ROOT)
    previous_cwd = os.getcwd()
    try:
        # mk-generator.py resolves frameworks/ relative to the current working directory.
        os.chdir(SOURCE_ROOT)
        text = generator.create_md_for_control(control)
    finally:
        os.chdir(previous_cwd)
    lines = text.splitlines()
    # The website keeps a back link directly below the title; regolibrary's
    # generator does not emit it.
    lines.insert(2, BACK_LINK)
    lines.insert(3, '')
    return '\n'.join(lines) + '\n'


def metadata_entry(categories, control):
    control_id = control['controlID'].upper()
    entry = categories.get(control_id, {})
    category = entry.get('category')
    if category not in ALLOWED_CATEGORIES:
        raise SystemExit(
            '%s: add an explicit category (%s) to %s'
            % (control_id, ', '.join(sorted(ALLOWED_CATEGORIES)), CATEGORIES_FILE)
        )
    return {'title': control['name'], 'category': category}


def set_source_root(source_dir):
    global SOURCE_ROOT, CATEGORIES_FILE
    SOURCE_ROOT = Path(source_dir).resolve()
    source_categories = SOURCE_ROOT / 'docs' / 'control-categories.json'
    if source_categories.is_file():
        CATEGORIES_FILE = source_categories
    else:
        CATEGORIES_FILE = TRUSTED_CATEGORIES_FILE


def load_categories():
    if not CATEGORIES_FILE.is_file():
        raise SystemExit('category map not found: %s' % CATEGORIES_FILE)
    return json.loads(CATEGORIES_FILE.read_text(encoding='utf-8'))


def available_control_ids():
    controls_dir = SOURCE_ROOT / 'controls'
    if not controls_dir.is_dir():
        raise SystemExit('controls directory not found in %s' % SOURCE_ROOT)
    ids = set()
    for path in sorted(controls_dir.glob('*.json')):
        control = json.loads(path.read_text(encoding='utf-8'))
        control_id = control.get('controlID', '').upper()
        if control_id:
            ids.add(control_id)
    return ids


def build_plan(control_ids, categories, generator):
    plan = []
    for control_id in control_ids:
        control = attach_rules(find_control(control_id))
        slug = generator.generate_slug(control)
        page = render_page(generator, control)
        entry = metadata_entry(categories, control)
        plan.append((control_id, slug, page, entry))
    return plan


def check_website_index(index_script):
    return subprocess.run(
        [sys.executable, str(index_script), '--check'],
        capture_output=True,
        text=True,
    )


def apply_website_handoff(website_dir, plan, dry_run=False):
    website = Path(website_dir)
    pages_dir = website / 'docs' / 'docs' / 'controls'
    metadata_path = website / 'scripts' / 'control_metadata.json'
    index_script = website / 'scripts' / 'generate_control_index.py'
    if not pages_dir.is_dir() or not metadata_path.is_file():
        raise SystemExit('%s does not look like a kubescape.io checkout' % website)
    if not index_script.is_file():
        raise SystemExit('website index generator not found: %s' % index_script)

    metadata = json.loads(metadata_path.read_text(encoding='utf-8'))
    pages_added = []
    metadata_added = []
    changed = []

    for control_id, slug, page, entry in plan:
        page_path = pages_dir / (slug + '.md')
        page_exists = page_path.exists()
        meta_exists = control_id in metadata

        if page_exists and meta_exists:
            print(
                'skip %s: website page and metadata already exist (editorial changes preserved)'
                % control_id
            )
            continue

        if not page_exists:
            if not dry_run:
                page_path.write_text(page, encoding='utf-8')
            pages_added.append(control_id)
        if not meta_exists:
            if not dry_run:
                metadata[control_id] = entry
            metadata_added.append(control_id)

        if page_exists and not meta_exists:
            print(
                'repair %s: website page exists (editorial changes preserved), adding missing metadata'
                % control_id
            )
        elif meta_exists and not page_exists:
            print(
                'repair %s: website metadata exists, adding missing page'
                % control_id
            )
        changed.append(control_id)

    if not dry_run and metadata_added:
        metadata_path.write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')

    index_updated = False
    if changed:
        index_updated = True
        if not dry_run:
            subprocess.check_call([sys.executable, str(index_script)])
            subprocess.check_call([sys.executable, str(index_script), '--check'])
    else:
        check_result = check_website_index(index_script)
        if check_result.returncode != 0:
            index_updated = True
            print('repair explorer index: %s is out of sync' % (pages_dir / 'index.md'))
            if not dry_run:
                subprocess.check_call([sys.executable, str(index_script)])
                subprocess.check_call([sys.executable, str(index_script), '--check'])

    if changed:
        print('website PR would update: %s' % ', '.join(changed))
    elif index_updated:
        print('website PR would update: explorer index')
    else:
        print('website PR would add: nothing')

    if dry_run:
        print('dry run: no files written')

    return {
        'pages_added': pages_added,
        'metadata_added': metadata_added,
        'changed': changed,
        'index_updated': index_updated,
    }


def sanitize_branch_part(value):
    cleaned = re.sub(r'[^a-z0-9._-]+', '-', value.lower()).strip('.-')
    return cleaned or 'item'


def build_branch_base(control_id=None, source_sha=None, run_id=None, run_attempt=None):
    scope = sanitize_branch_part(control_id) if control_id else 'batch'
    sha_part = sanitize_branch_part((source_sha or 'local')[:7])
    if run_id:
        attempt = sanitize_branch_part(str(run_attempt or '1'))
        run_part = '%s-%s' % (sanitize_branch_part(str(run_id)), attempt)
    else:
        run_part = 'local'
    return 'control-docs/%s-%s-%s' % (scope, sha_part, run_part)


def list_remote_branches(website_dir, prefix):
    result = subprocess.run(
        ['git', '-C', str(website_dir), 'ls-remote', '--heads', 'origin', prefix + '*'],
        capture_output=True,
        text=True,
        check=True,
    )
    branches = set()
    for line in result.stdout.splitlines():
        parts = line.split('\t', 1)
        if len(parts) == 2 and parts[1].startswith('refs/heads/'):
            branches.add(parts[1][len('refs/heads/'):])
    return branches


def choose_unique_branch(website_dir, base_branch_name):
    existing = list_remote_branches(website_dir, base_branch_name)
    # Lock refs reserve a name even before the proposal ref exists.
    existing.update(
        name[:-5] for name in list(existing) if name.endswith('-lock')
    )
    if base_branch_name not in existing:
        return base_branch_name
    suffix = 2
    while '%s-%d' % (base_branch_name, suffix) in existing:
        suffix += 1
    return '%s-%d' % (base_branch_name, suffix)


def create_local_lock_ref(website_dir):
    """Create a unique local ref used only to reserve a remote ref."""
    nonce = uuid.uuid4().hex
    blob = subprocess.check_output(
        ['git', '-C', str(website_dir), 'hash-object', '-w', '--stdin'],
        input=nonce, text=True,
    ).strip()
    tree = subprocess.check_output(
        ['git', '-C', str(website_dir), 'mktree'],
        input='100644 blob %s\tlock\n' % blob, text=True,
    ).strip()
    lock_sha = subprocess.check_output(
        ['git', '-C', str(website_dir), 'commit-tree', tree, '-m', 'handoff lock'],
        text=True,
    ).strip()
    local_ref = 'refs/handoff-locks/' + nonce
    subprocess.check_call(
        ['git', '-C', str(website_dir), 'update-ref', local_ref, lock_sha]
    )
    return local_ref, lock_sha


def cleanup_orphaned_locks(website_dir, prefix='control-docs/'):
    """Delete <branch>-lock refs whose matching proposal branch no longer exists.

    A live proposal branch keeps its -lock ref so a concurrent publisher with
    an identical commit SHA cannot gain false ownership via a no-op push. Once
    the proposal branch has been deleted (after PR merge or close), its exact
    observed -lock SHA is removed with --force-with-lease.
    """
    result = subprocess.run(
        ['git', '-C', str(website_dir), 'ls-remote', '--heads', 'origin', prefix + '*'],
        capture_output=True,
        text=True,
        check=True,
    )
    refs = {}
    for line in result.stdout.splitlines():
        parts = line.split('\t', 1)
        if len(parts) == 2 and parts[1].startswith('refs/heads/'):
            refs[parts[1][len('refs/heads/'):]] = parts[0]

    removed = []
    for name, sha in sorted(refs.items()):
        if not name.endswith('-lock'):
            continue
        proposal_branch = name[:-5]
        if proposal_branch in refs:
            continue
        if release_lock_ref(website_dir, 'refs/heads/' + name, sha):
            removed.append(name)
    if removed:
        print('cleaned up orphaned lock ref(s): %s' % ', '.join(removed))
    else:
        print('no orphaned lock refs found')
    return removed


def release_lock_ref(website_dir, lock_ref, lock_sha):
    """Release an owned reservation ref only while it still holds our SHA."""
    result = subprocess.run(
        [
            'git', '-C', str(website_dir), 'push', 'origin',
            '--force-with-lease=%s:%s' % (lock_ref, lock_sha),
            ':%s' % lock_ref,
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(
            'warning: failed to release lock ref %s (%s)' % (lock_ref, result.stderr.strip()),
            file=sys.stderr,
        )
        return False
    return True


def find_existing_pr(website_dir, target_repo, base_branch, head_branch, expected_sha):
    """Check whether an open PR for head_branch already matches expected_sha.

    Returns:
      - PR URL string if an open PR matching expected_sha is found
      - None if lookup succeeded and no open PR exists for head_branch
    Raises subprocess.CalledProcessError / ValueError if reconciliation fails
    or if an open PR for head_branch points to a different commit.
    """
    result = subprocess.run(
        [
            'gh',
            'pr',
            'list',
            '--repo',
            target_repo,
            '--base',
            base_branch,
            '--head',
            head_branch,
            '--state',
            'open',
            '--json',
            'url,headRefOid',
            '--limit',
            '10',
        ],
        cwd=str(website_dir),
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(result.stdout or '[]')
    if not isinstance(data, list):
        raise ValueError('unexpected gh pr list response')
    if not data:
        return None
    for item in data:
        if not isinstance(item, dict):
            raise ValueError('unexpected gh pr list entry')
        if item.get('headRefOid') == expected_sha and item.get('url'):
            return str(item['url']).strip()
    raise ValueError('open PR for %s does not match commit %s' % (head_branch, expected_sha))


def _is_safe_posix_relpath(path):
    if not path or path.startswith('/') or path.endswith('/') or '\\' in path or '//' in path:
        return False
    parts = path.split('/')
    return all(part not in ('', '.', '..') for part in parts)


def validate_patch(patch_path):
    """Validate a prepared kubescape.io patch against the allowed docs scope.

    Raises SystemExit if the patch is empty, malformed, binary, contains
    deletions/renames/copies/mode changes/symlinks/submodules, or touches any
    file outside the intended handoff allowlist.
    """
    patch_file = Path(patch_path)
    if not patch_file.is_file():
        raise SystemExit('patch file not found: %s' % patch_file)
    try:
        with patch_file.open('r', encoding='utf-8', newline='') as handle:
            raw = handle.read()
    except UnicodeDecodeError as exc:
        raise SystemExit('patch must be valid UTF-8 text: %s' % exc) from exc
    if not raw.strip():
        raise SystemExit('patch file is empty: %s' % patch_file)

    # Split strictly on '\n' so Unicode line separators (e.g. U+2028/U+2029,
    # form feeds) inside file content cannot forge diff header boundaries.
    lines = raw.split('\n')
    if raw.endswith('\n'):
        lines.pop()
    sections = []
    current = None
    for line in lines:
        if line.startswith('diff --git '):
            if current is not None:
                sections.append(current)
            current = {'header': line, 'lines': []}
        elif current is not None:
            current['lines'].append(line)
        elif line.strip():
            raise SystemExit('unexpected content before first diff header: %s' % line)
    if current is not None:
        sections.append(current)
    if not sections:
        raise SystemExit('patch contains no file diffs')

    control_page_re = re.compile(r'^docs/docs/controls/[A-Za-z0-9][A-Za-z0-9._-]*\.md$')
    hunk_header_re = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$')
    seen_paths = set()
    validated = []

    for section in sections:
        header = section['header']
        match = re.fullmatch(r'diff --git a/(\S+) b/(\S+)', header)
        if not match:
            raise SystemExit('unsupported or malformed diff header: %s' % header)
        old_path, new_path = match.group(1), match.group(2)
        if old_path != new_path:
            raise SystemExit('renames are not allowed in handoff patch: %s -> %s' % (old_path, new_path))
        if not _is_safe_posix_relpath(new_path):
            raise SystemExit('unsafe path in handoff patch: %s' % new_path)
        if new_path in seen_paths:
            raise SystemExit('duplicate diff entry in handoff patch: %s' % new_path)
        seen_paths.add(new_path)

        is_new = False
        saw_minus = False
        saw_plus = False
        saw_hunk = False
        old_rem = 0
        new_rem = 0
        allow_no_newline = False
        for entry in section['lines']:
            if old_rem > 0 or new_rem > 0:
                if allow_no_newline and entry == '\\ No newline at end of file':
                    allow_no_newline = False
                    continue
                if entry.startswith(' '):
                    old_rem -= 1
                    new_rem -= 1
                    allow_no_newline = True
                elif entry.startswith('-'):
                    old_rem -= 1
                    allow_no_newline = True
                elif entry.startswith('+'):
                    new_rem -= 1
                    allow_no_newline = True
                else:
                    raise SystemExit('malformed hunk line in %s: %s' % (new_path, entry))
                if old_rem < 0 or new_rem < 0:
                    raise SystemExit('hunk line count mismatch in %s' % new_path)
                continue

            if saw_hunk:
                if allow_no_newline and entry == '\\ No newline at end of file':
                    allow_no_newline = False
                    continue
                hunk_match = hunk_header_re.match(entry)
                if hunk_match:
                    old_rem = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
                    new_rem = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
                    allow_no_newline = False
                    continue
                raise SystemExit('unexpected trailing record after hunk in %s: %s' % (new_path, entry))

            hunk_match = hunk_header_re.match(entry)
            if hunk_match:
                if not saw_minus or not saw_plus:
                    raise SystemExit('hunk header before ---/+++ headers in %s' % new_path)
                saw_hunk = True
                old_rem = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
                new_rem = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
                allow_no_newline = False
                continue
            if entry.startswith('@@ '):
                raise SystemExit('malformed hunk header in %s: %s' % (new_path, entry))
            if entry.startswith(('rename from ', 'rename to ', 'copy from ', 'copy to ')):
                raise SystemExit('rename/copy operations are not allowed in %s' % new_path)
            if entry.startswith(('old mode ', 'new mode ')):
                raise SystemExit('mode changes are not allowed in %s' % new_path)
            if entry.startswith('deleted file mode '):
                raise SystemExit('deletions are not allowed in handoff patch: %s' % new_path)
            if entry.startswith('new file mode '):
                mode = entry.split('new file mode ', 1)[1].strip()
                if mode != '100644':
                    raise SystemExit('unsupported file mode %s for new file %s' % (mode, new_path))
                is_new = True
                continue
            if entry.startswith('index '):
                parts = entry.split()
                if len(parts) >= 3 and parts[2] != '100644':
                    raise SystemExit('unsupported file mode %s for %s' % (parts[2], new_path))
                continue
            if entry == 'GIT binary patch' or entry.startswith('Binary files '):
                raise SystemExit('binary diffs are not allowed in handoff patch: %s' % new_path)
            if entry.startswith('--- '):
                saw_minus = True
                expected_minus = '/dev/null' if is_new else 'a/' + new_path
                if entry[4:] != expected_minus:
                    raise SystemExit('unexpected --- header for %s: %s' % (new_path, entry))
                continue
            if entry.startswith('+++ '):
                saw_plus = True
                if entry[4:] != 'b/' + new_path:
                    raise SystemExit('unexpected +++ header for %s: %s' % (new_path, entry))
                continue
            raise SystemExit('unexpected diff metadata line in %s: %s' % (new_path, entry))

        if old_rem != 0 or new_rem != 0:
            raise SystemExit('truncated hunk in %s' % new_path)
        if not saw_minus or not saw_plus:
            raise SystemExit('incomplete diff headers for %s' % new_path)

        if new_path == 'scripts/control_metadata.json':
            if is_new:
                raise SystemExit('scripts/control_metadata.json must already exist (cannot be newly created)')
        elif new_path == 'docs/docs/controls/index.md':
            pass
        elif control_page_re.match(new_path):
            if not is_new:
                raise SystemExit('existing control page cannot be modified: %s' % new_path)
        else:
            raise SystemExit('path outside allowed handoff scope: %s' % new_path)

        validated.append(new_path)

    print('validated handoff patch (%d file(s)): %s' % (len(validated), ', '.join(validated)))
    return validated


def submit_website_pr(
    website_dir,
    control_id=None,
    source_sha=None,
    source_ref=None,
    run_id=None,
    run_attempt=None,
    target_repo='kubescape/kubescape.io',
    base_branch='main',
):
    website = Path(website_dir)
    subprocess.check_call(['git', '-C', str(website), 'add', '--', *WEBSITE_STAGE_PATHS])
    diff_result = subprocess.run(
        ['git', '-C', str(website), 'diff', '--cached', '--quiet']
    )
    if diff_result.returncode == 0:
        print('No new control pages to hand off')
        return None

    subprocess.check_call(
        ['git', '-C', str(website), 'config', 'user.name', 'regolibrary-bot']
    )
    subprocess.check_call(
        ['git', '-C', str(website), 'config', 'user.email', 'regolibrary-bot@users.noreply.github.com']
    )

    branch_base = build_branch_base(
        control_id=control_id,
        source_sha=source_sha,
        run_id=run_id,
        run_attempt=run_attempt,
    )
    branch = choose_unique_branch(website, branch_base)

    start_ref = subprocess.check_output(
        ['git', '-C', str(website), 'rev-parse', '--abbrev-ref', 'HEAD'],
        text=True,
    ).strip()
    if start_ref == 'HEAD':
        start_ref = subprocess.check_output(
            ['git', '-C', str(website), 'rev-parse', 'HEAD'],
            text=True,
        ).strip()

    subprocess.check_call(['git', '-C', str(website), 'checkout', '-b', branch])
    subprocess.check_call(['git', '-C', str(website), 'commit', '-m', PR_TITLE])

    source_desc = source_sha or 'local'
    if source_ref:
        source_desc = '%s (%s)' % (source_desc, source_ref)
    body = (
        'Generated from kubescape/regolibrary at %s. '
        'Existing pages and their editorial changes are left untouched.' % source_desc
    )

    pushed = False
    local_lock_ref = None
    try:
        commit_sha = subprocess.check_output(
            ['git', '-C', str(website), 'rev-parse', 'HEAD'],
            text=True,
        ).strip()
        lock_ref = 'refs/heads/%s-lock' % branch
        local_lock_ref, lock_sha = create_local_lock_ref(website)
        # Reserve the name and create the proposal in one atomic push. The
        # unique lock ref gives exclusive ownership even when two publishers
        # select the same name and produce the same commit.
        subprocess.run(
            [
                'git', '-C', str(website), 'push', '--atomic', 'origin',
                'HEAD:refs/heads/%s' % branch,
                '%s:%s' % (local_lock_ref, lock_ref),
            ],
            check=True,
        )
        pushed = True
        pr_result = subprocess.run(
            [
                'gh',
                'pr',
                'create',
                '--repo',
                target_repo,
                '--base',
                base_branch,
                '--head',
                branch,
                '--title',
                PR_TITLE,
                '--body',
                body,
            ],
            cwd=str(website),
            capture_output=True,
            text=True,
            check=True,
        )
    except subprocess.CalledProcessError as create_error:
        # Reconcile remote PR state before deleting refs so a PR accepted
        # remotely during a client timeout/error is never orphaned.
        if pushed:
            reconciled_url = None
            reconcile_failed = False
            try:
                reconciled_url = find_existing_pr(website, target_repo, base_branch, branch, commit_sha)
            except (subprocess.CalledProcessError, ValueError) as reconcile_error:
                reconcile_failed = True
                print(
                    'warning: could not reconcile remote PR state for %s; '
                    'leaving remote refs intact (%s)' % (branch, reconcile_error),
                    file=sys.stderr,
                )

            if reconciled_url:
                # Keep both the PR branch and its -lock ref while the PR branch
                # exists so an identical-SHA retry cannot steal ownership.
                print('reconciled existing website PR: %s' % reconciled_url)
                return {'branch': branch, 'pr_url': reconciled_url}

            if not reconcile_failed:
                # Delete both refs only while they still hold this submission's
                # values; a concurrent owner's refs cannot be removed.
                subprocess.run(
                    [
                        'git', '-C', str(website), 'push', '--atomic', 'origin',
                        '--force-with-lease=refs/heads/%s:%s' % (branch, commit_sha),
                        '--force-with-lease=%s:%s' % (lock_ref, lock_sha),
                        ':refs/heads/%s' % branch,
                        ':%s' % lock_ref,
                    ],
                    capture_output=True,
                    text=True,
                )
        subprocess.run(
            ['git', '-C', str(website), 'reset', '--mixed', 'HEAD~1'],
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ['git', '-C', str(website), 'checkout', start_ref],
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ['git', '-C', str(website), 'branch', '-D', branch],
            capture_output=True,
            text=True,
        )
        raise create_error
    finally:
        if local_lock_ref:
            subprocess.run(
                ['git', '-C', str(website), 'update-ref', '-d', local_lock_ref],
                capture_output=True,
                text=True,
            )

    # Keep <branch>-lock on origin while <branch> exists: git push returns 0
    # ("Everything up-to-date") when a concurrent publisher pushes an identical
    # commit SHA, so the unique lock ref remains the ownership guard until the
    # proposal branch is deleted (cleaned up via --cleanup-locks).
    pr_url = pr_result.stdout.strip()
    if pr_url:
        print('opened website PR: %s' % pr_url)
    return {'branch': branch, 'pr_url': pr_url}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--control-id', help='control ID, e.g. C-0327')
    parser.add_argument(
        '--all-categories',
        action='store_true',
        help='prepare every control listed in docs/control-categories.json',
    )
    parser.add_argument(
        '--website-dir',
        type=Path,
        help='path to a kubescape.io checkout; apply new pages and metadata there',
    )
    parser.add_argument(
        '--source-dir',
        type=Path,
        help='read controls, rules and categories from this revision (defaults to this checkout)',
    )
    parser.add_argument(
        '--output-dir',
        type=Path,
        help='write generated pages and a metadata snippet to this directory',
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='print the website PR plan without writing to the website checkout',
    )
    parser.add_argument(
        '--submit-pr',
        action='store_true',
        help='stage, commit, push a unique branch, and open the website pull request',
    )
    parser.add_argument(
        '--submit-pr-only',
        action='store_true',
        help='submit changes already staged in the website checkout; run no generators',
    )
    parser.add_argument(
        '--validate-patch',
        type=Path,
        help='validate a prepared patch against the allowed docs paths and file types',
    )
    parser.add_argument(
        '--cleanup-locks',
        action='store_true',
        help='remove remote control-docs/*-lock refs whose proposal branch no longer exists',
    )
    args = parser.parse_args()

    if args.cleanup_locks:
        if not args.website_dir:
            parser.error('--cleanup-locks requires --website-dir')
        if args.dry_run or args.validate_patch or args.submit_pr or args.submit_pr_only or args.control_id or args.all_categories or args.output_dir or args.source_dir:
            parser.error('--cleanup-locks cannot be combined with other action flags')
        cleanup_orphaned_locks(args.website_dir.resolve())
        return

    if args.validate_patch:
        if args.submit_pr or args.submit_pr_only or args.control_id or args.all_categories or args.website_dir or args.output_dir or args.source_dir:
            parser.error('--validate-patch cannot be combined with other action flags')
        validate_patch(args.validate_patch)
        return

    if (args.submit_pr or args.submit_pr_only) and not args.website_dir:
        parser.error('PR submission requires --website-dir')
    if (args.submit_pr or args.submit_pr_only) and args.dry_run:
        parser.error('PR submission cannot be used with --dry-run')
    if args.submit_pr and args.submit_pr_only:
        parser.error('use either --submit-pr or --submit-pr-only')

    website_dir = args.website_dir.resolve() if args.website_dir else None
    output_dir = args.output_dir.resolve() if args.output_dir else None

    if args.submit_pr_only:
        submit_website_pr(
            website_dir=website_dir,
            control_id=args.control_id or None,
            source_sha=os.environ.get('SOURCE_SHA') or None,
            source_ref=os.environ.get('SOURCE_REF') or None,
            run_id=os.environ.get('RUN_ID') or None,
            run_attempt=os.environ.get('RUN_ATTEMPT') or None,
        )
        return

    if args.control_id and args.all_categories:
        parser.error('use either --control-id or --all-categories')
    if not args.control_id and not args.all_categories:
        parser.error('specify --control-id or --all-categories')

    if args.source_dir:
        set_source_root(args.source_dir)
    categories = load_categories()
    if args.all_categories:
        using_fallback = (
            CATEGORIES_FILE == TRUSTED_CATEGORIES_FILE
            and SOURCE_ROOT != REPO_ROOT
            and not (SOURCE_ROOT / 'docs' / 'control-categories.json').is_file()
        )
        if using_fallback:
            print(
                'source revision %s has no docs/control-categories.json; using trusted map %s'
                % (SOURCE_ROOT, CATEGORIES_FILE)
            )
            present = available_control_ids()
            control_ids = [cid for cid in sorted(categories) if cid.upper() in present]
        else:
            control_ids = sorted(categories)
    else:
        control_ids = [args.control_id.upper()]

    generator = load_generator()
    plan = build_plan(control_ids, categories, generator)

    for control_id, slug, _page, entry in plan:
        print('%s: page docs/controls/%s.md, category %s' % (control_id, slug, entry['category']))

    if output_dir:
        (output_dir / 'docs' / 'controls').mkdir(parents=True, exist_ok=True)
        for _control_id, slug, page, _entry in plan:
            (output_dir / 'docs' / 'controls' / (slug + '.md')).write_text(page, encoding='utf-8')
        (output_dir / 'control_metadata_snippet.json').write_text(
            json.dumps({control_id: entry for control_id, _slug, _page, entry in plan}, indent=2) + '\n',
            encoding='utf-8',
        )
        print('wrote generated artifacts to %s' % output_dir)

    if website_dir:
        apply_website_handoff(website_dir, plan, dry_run=args.dry_run)

    if args.submit_pr:
        submit_website_pr(
            website_dir=website_dir,
            control_id=args.control_id or None,
            source_sha=os.environ.get('SOURCE_SHA') or None,
            source_ref=os.environ.get('SOURCE_REF') or None,
            run_id=os.environ.get('RUN_ID') or None,
            run_attempt=os.environ.get('RUN_ATTEMPT') or None,
        )


if __name__ == '__main__':
    main()
