#!/usr/bin/env python3
"""Prepare control pages and explorer metadata for the kubescape.io handoff.

The website's index generator requires an explicit category for every control
page. Categories are maintained in docs/control-categories.json; existing
website pages are never overwritten, so editorial changes are preserved.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CATEGORIES_FILE = REPO_ROOT / 'docs' / 'control-categories.json'
ALLOWED_CATEGORIES = {'container', 'rbac', 'network', 'cluster'}
BACK_LINK = '[← Back to all controls](index.md)'


def load_generator():
    spec = importlib.util.spec_from_file_location(
        'mk_generator', REPO_ROOT / 'scripts' / 'mk-generator.py'
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    os.chdir(REPO_ROOT)
    return module


def find_control(generator, control_id):
    for path in sorted((REPO_ROOT / 'controls').glob('*.json')):
        control = json.loads(path.read_text(encoding='utf-8'))
        if control.get('controlID', '').upper() == control_id.upper():
            return control
    raise SystemExit('control %s not found in %s' % (control_id, REPO_ROOT / 'controls'))


def attach_rules(control):
    control['rules'] = []
    for rule_directory_name in os.listdir('rules'):
        rule_metadata = os.path.join('rules', rule_directory_name, 'rule.metadata.json')
        if os.path.isfile(rule_metadata):
            rule = json.loads(Path(rule_metadata).read_text(encoding='utf-8'))
            if rule['name'] in control.get('rulesNames', []):
                control['rules'].append(rule)
    return control


def render_page(generator, control):
    text = generator.create_md_for_control(control)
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
        '--output-dir',
        type=Path,
        help='write generated pages and a metadata snippet to this directory',
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='print the website PR plan without writing to the website checkout',
    )
    args = parser.parse_args()

    if args.control_id and args.all_categories:
        parser.error('use either --control-id or --all-categories')
    if not args.control_id and not args.all_categories:
        parser.error('specify --control-id or --all-categories')

    categories = json.loads(CATEGORIES_FILE.read_text(encoding='utf-8'))
    control_ids = sorted(categories) if args.all_categories else [args.control_id.upper()]

    generator = load_generator()
    plan = []
    for control_id in control_ids:
        control = attach_rules(find_control(generator, control_id))
        slug = generator.generate_slug(control)
        page = render_page(generator, control)
        entry = metadata_entry(categories, control)
        plan.append((control_id, slug, page, entry))

    for control_id, slug, _page, entry in plan:
        print('%s: page docs/controls/%s.md, category %s' % (control_id, slug, entry['category']))

    if args.output_dir:
        output = args.output_dir
        (output / 'docs' / 'controls').mkdir(parents=True, exist_ok=True)
        for _control_id, slug, page, _entry in plan:
            (output / 'docs' / 'controls' / (slug + '.md')).write_text(page, encoding='utf-8')
        (output / 'control_metadata_snippet.json').write_text(
            json.dumps({control_id: entry for control_id, _slug, _page, entry in plan}, indent=2) + '\n',
            encoding='utf-8',
        )
        print('wrote generated artifacts to %s' % output)

    if args.website_dir:
        website = args.website_dir
        pages_dir = website / 'docs' / 'docs' / 'controls'
        metadata_path = website / 'scripts' / 'control_metadata.json'
        if not pages_dir.is_dir() or not metadata_path.is_file():
            raise SystemExit('%s does not look like a kubescape.io checkout' % website)

        metadata = json.loads(metadata_path.read_text(encoding='utf-8'))
        changed = []
        for control_id, slug, page, entry in plan:
            page_path = pages_dir / (slug + '.md')
            if page_path.exists():
                print('skip %s: website page already exists (editorial changes preserved)' % control_id)
                continue
            if control_id in metadata:
                print('skip %s: website metadata already exists' % control_id)
                continue
            if not args.dry_run:
                page_path.write_text(page, encoding='utf-8')
                metadata[control_id] = entry
            changed.append(control_id)

        if not args.dry_run and changed:
            metadata_path.write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
            index_script = website / 'scripts' / 'generate_control_index.py'
            if index_script.is_file():
                import subprocess
                subprocess.check_call(['python3', str(index_script)])

        print('website PR would add: %s' % (', '.join(changed) if changed else 'nothing'))
        if args.dry_run:
            print('dry run: no files written')


if __name__ == '__main__':
    main()
