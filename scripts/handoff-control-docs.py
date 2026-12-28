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
    except subprocess.CalledProcessError:
        # Avoid leaving an orphaned remote branch or committed state on retry,
        # and never delete another submission's remote branch on a rejected push.
        if pushed:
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
        raise
    finally:
        if local_lock_ref:
            subprocess.run(
                ['git', '-C', str(website), 'update-ref', '-d', local_lock_ref],
                capture_output=True,
                text=True,
            )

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
    args = parser.parse_args()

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
