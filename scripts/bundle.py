import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from os import path

import requests
import yaml


# Bundle
BUNDLE_NAME = 'kubescape_regolibrary_bundle'
BUNDLE_ARTIFACTS = ('modules', 'rules', 'controls', 'frameworks', 'data.json')

# Utils
# The stock OPA v1 builder needs helpers written in Rego v1.
OPA_UTILS_MODULES_URL = 'https://raw.githubusercontent.com/kubescape/opa-utils/v0.0.322/resources/dependencies.go'
PACKAGE_REGEX = r"(?m)^package[ \t]+(\S+)"

# Dirs
RULES_DIR = 'rules'
CONTROLS_DIR = 'controls'
FRAMEWORKS_DIR = 'frameworks'


# Templates
CONTROL_TEMPLATE = \
    """package armo_builtins.controls.{control_id}

evaluate(patch) := data.armo_builtins.controls.control_msg(rules, metadata) if {{
    metadata := object.union(rego.metadata.rule().custom, patch)
    rules := [msg | msg := data.armo_builtins.controls.{control_id}.rules[_][i]]
}}

deny := evaluate({{}})

{rules}
"""

CONTROL_MESSAGE_REGO = \
    """package armo_builtins.controls

control_msg(rules, metadata) := msgs if {{
    data.settings.verbose
    msgs := [object.union(rule, metadata) |
        rule := rules[_]
    ]
}} else := msg if {{
    data.settings.metadata
    msg := object.union({{"results": rules}},  metadata)
}} else := rules

"""

FRAMEWORK_TEMPLATE = \
    """package armo_builtins.frameworks.{framework_name}

deny := data.armo_builtins.frameworks.framework_msg(controls, rego.metadata.rule().custom) if {{
    count(controls) > 0
}}

{controls}
"""

FRAMEWORK_MESSAGE_REGO = \
    """package armo_builtins.frameworks

framework_msg(controls, metadata) := msgs if {{
    data.settings.verbose
    msgs := [object.union(msg, {{"framework":metadata.name, "frameworkDescription":metadata.description}}) |
        msg := controls[id][i]
    ]
}} else := msg if {{
    data.settings.metadata
    msg := object.union({{"results": controls}},  metadata)
}} else := simple if {{
    simple := [msg |
        msg := controls[i][j]
    ]
}}
"""

# TODO: Add framework subsection information


removed_controls = {}  # control ID to display name
removed_rules = list()


def normalize_rule_name(name) -> str:
    """
    Normalize rule name to be used as a package name

    :param name: rule name

    :return: normalized rule name
    """
    return re.sub(r'[^a-zA-Z0-9_]', '_', name)


def copy_rules(regolibrary_path, dst) -> None:
    """
    Copy rules from the regolibrary repo.

    :param regolibrary_path: path to the regolibrary directory
    :param dst: path to the destination directory
    """
    rules_path = path.join(regolibrary_path, RULES_DIR)
    for name in os.listdir(rules_path):
        source = path.join(rules_path, name)
        if not path.isfile(path.join(source, 'rule.metadata.json')):
            continue
        target = path.join(dst, RULES_DIR, name)
        os.makedirs(target)
        for filename in os.listdir(source):
            if filename == 'rule.metadata.json' or (filename.endswith('.rego') and not filename.endswith('_test.rego')):
                shutil.copy(path.join(source, filename), target)


def copy_modules(regolibrary_path, dst) -> None:
    """
    Copy utilities rego modules.
    Currently, we are using the modules from opa-utils repo.
    Ideally, we should have them in the regolibrary repo, under `/modules`.

    :param regolibrary_path: path to the regolibrary directory
    :param dst: path to the destination directory
    """
    # First try to copy the modules from the regolibrary
    regolibrary_modules_path = path.join(regolibrary_path, 'modules')
    if path.exists(regolibrary_modules_path):
        shutil.copytree(regolibrary_modules_path, path.join(dst, 'modules'))
        return

    # If the modules are not in the regolibrary, try to copy them from the opa-utils package
    rs = requests.get(OPA_UTILS_MODULES_URL, timeout=30)
    rs.raise_for_status()

    multi_line_var_regex = r"var\s+?\S+\s+?=\s+?`[\s+?\n]?([^`]+)`"
    for match in re.finditer(multi_line_var_regex, rs.text, re.MULTILINE):
        content = match.group(1)
        package_name = re.search(PACKAGE_REGEX, content).group(1)
        module_path = path.join(dst, 'modules', f'{package_name}.rego')
        os.makedirs(path.dirname(module_path), exist_ok=True)
        with open(module_path, 'w') as f:
            f.write(content)


def rename_packages(rules_path) -> None:
    """
    Rename rules packages to avoid conflicts with other packages.
    armo_builtins -> armo_builtins.{rule_name}.{file_name} (file_name is raw and filter, normally)

    :param rules_path: path to the rules directory
    """
    for root, dirs, files in os.walk(rules_path):
        # first, get rule name from rule.metadata.json
        if not 'rule.metadata.json' in files:
            continue
        for file in files:
            if file == 'rule.metadata.json':
                with open(path.join(root, file)) as f:
                    metadata = json.load(f)
                    rule_name = metadata['name']
                    break

        # Normalize rule name
        rule_name = normalize_rule_name(rule_name)

        # Rename package names
        for file in files:
            filename, file_extension = path.splitext(file)
            if not file_extension == '.rego':
                continue
            # Split raw modules share deny rules and package-private helpers.
            if filename.startswith('raw_'):
                filename = 'raw'
            with open(path.join(root, file)) as f:
                content = f.read()
            content = re.sub(
                PACKAGE_REGEX, f"package armo_builtins.rules.{rule_name}.{filename}", content)
            with open(path.join(root, file), 'w') as f:
                f.write(content)


def remove_invalid_rules(rules_path) -> None:
    """
    Remove rules that are using invalid functions

    :param rules_path: path to the rules directory
    """
    custom_builtin = re.compile(r'\b(?:armo\.\w+|cosign\.\w+|image\.parse_normalized_name)\s*\(')
    comments_and_strings = re.compile(r'#[^\n]*|`[^`]*`|"(?:\\.|[^"\\])*"')
    for root, _, files in os.walk(rules_path):
        for file in files:
            _, file_extension = path.splitext(file)
            if not file_extension == '.rego':
                continue
            with open(path.join(root, file)) as f:
                content = f.read()
            if custom_builtin.search(comments_and_strings.sub(' ', content)):
                with open(path.join(root, 'rule.metadata.json')) as f:
                    removed_rules.append(json.load(f)['name'])
                # Exclude the complete rule, including its resource enumerator.
                for sibling in files:
                    if sibling.endswith('.rego'):
                        os.remove(path.join(root, sibling))
                break


def add_metadata_to_rego(path, metadata, use_custom=True, scope="rule") -> None:
    """
    Add metadata to rego files
    https://www.openpolicyagent.org/docs/latest/annotations/

    :param path: Path to the rego file
    :param metadata: Metadata to add
    :param use_custom: If true, add metadata to custom field
    :param scope: Scope of the metadata. Can be rule, package or file
    """

    if use_custom:
        metadata = {
            'custom': metadata,
        }
    metadata["scope"] = scope if not metadata.get(
        "scope") else metadata["scope"]

    # Construct rego annotation string
    metadata = yaml.dump(metadata)
    metadata_lines = metadata.splitlines()
    metadata_lines = [f'# {line}' for line in metadata_lines]
    metadata_lines = ["", "# METADATA"] + metadata_lines + [""]

    # Read rego file
    with open(path) as f:
        rego_content = f.read()

    # Find the right place to insert the metadata

    rego_lines = rego_content.splitlines()
    for i, line in enumerate(rego_lines):
        line = line.strip()
        if not line.startswith('package') and \
                not line.startswith('import') and \
                not line.startswith('#') and \
                line != '':
            break

    # Insert the metadata
    rego_lines = rego_lines[:i] + metadata_lines + rego_lines[i:]
    rego_content = '\n'.join(rego_lines)

    # Write the file
    with open(path, 'w') as f:
        f.write(rego_content)


def add_metadata_to_rule(rule_dir) -> None:
    """
    Add OPA rules metadata to regolibrary rules, using the metadata from the `rule.metadata.json` file
    https://www.openpolicyagent.org/docs/latest/annotations/

    :param rule_dir: Path to the rule directory
    """

    # get metadata
    metadata_path = path.join(rule_dir, 'rule.metadata.json')
    with open(metadata_path) as f:
        metadata = json.load(f)

    rego_file_path = path.join(rule_dir, 'raw.rego')
    if not path.exists(rego_file_path):
        return

    add_metadata_to_rego(rego_file_path, metadata)


def add_metadata_to_rules(rules_path) -> None:
    """
    Add OPA rules metadata to regolibrary rules
    https://www.openpolicyagent.org/docs/latest/annotations/

    :param rules_path: Path to the rules directory
    """
    for root, _, files in os.walk(rules_path):
        if 'rule.metadata.json' in files:
            add_metadata_to_rule(root)


def generate_controls(regolibrary_path, dst) -> dict:
    """
    Generate controls from regolibrary.

    :param regolibrary_path: Path to the regolibrary directory
    :param dst: Path to the destination directory
    """
    src_controls_path = path.join(regolibrary_path, CONTROLS_DIR)
    controls_path = path.join(dst, CONTROLS_DIR)
    os.makedirs(controls_path, exist_ok=True)

    # Controls message rego utility
    with open(path.join(controls_path, 'utils.rego'), 'w') as f:
        f.write(CONTROL_MESSAGE_REGO.format())

    control_ids = {}
    # Generate and enrich controls rego files
    for file_name in os.listdir(src_controls_path):
        src_file_path = path.join(src_controls_path, file_name)
        if path.isdir(src_file_path) or not file_name.endswith('.json'):
            continue

        # Load metadata
        with open(src_file_path) as f:
            metadata = json.load(f)

        # Destination file path
        dst_file_name, _ = path.splitext(file_name)
        dst_file_name = f'{dst_file_name}.rego'
        dst_file_path = path.join(controls_path, dst_file_name)

        # Generate rego file
        control_ids[metadata['controlID']] = metadata['name']
        control_rego = generate_control(metadata)
        if not control_rego:
            removed_controls[metadata['controlID']] = metadata['name']
            continue

        with open(dst_file_path, 'w') as f:
            f.write(control_rego)

        # Enrich rego file with metadata
        add_metadata_to_rego(dst_file_path, metadata)

    return control_ids


def generate_control(metadata) -> str:
    """
    Generate a rego file for a control.

    :param metadata: Control metadata

    :return: Control Rego file content
    """
    rules = []

    if any(rule in removed_rules for rule in metadata['rulesNames']):
        return ""

    for rule in metadata['rulesNames']:
        rule = normalize_rule_name(rule)
        rules.append(f"rules contains data.armo_builtins.rules.{rule}.raw.deny")
    assert len(
        rules) > 0, f'No rules found for control ({metadata["controlID"]}) "{metadata["name"]}" '
    rules = '\n'.join(rules)
    control_id = normalize_rule_name(metadata['controlID'])
    return CONTROL_TEMPLATE.format(control_id=control_id, rules=rules)
    # TODO: .filter rules


def generate_framework(metadata, control_ids) -> str:
    """
    Generate the framework rego file

    :param control_ids: Map of control IDs to catalog names
    :param metadata: Metadata of the framework

    :return: Framework rego file content
    """
    controls = []
    if 'activeControls' in metadata:
        members = metadata['activeControls']
    else:
        # The legacy YAML-scanning framework identifies controls by name.
        ids_by_name = {name: cid for cid, name in control_ids.items()}
        members = []
        for name in metadata['controlsNames']:
            if name in ids_by_name:
                members.append({'controlID': ids_by_name[name]})
            else:
                print(f"WARNING: Framework: '{metadata['name']}' Cannot find control: '{name}'")
    for member in members:
        control_id = member['controlID']
        if control_id not in control_ids:
            raise ValueError(f"Framework '{metadata['name']}' refers to unknown control '{control_id}'")
        if control_id in removed_controls:
            continue
        ctrl_id = normalize_rule_name(control_id)
        patch = json.dumps(member.get('patch', {}))
        controls.append(
            f'controls["{ctrl_id}"] := data.armo_builtins.controls.{ctrl_id}.evaluate({patch})')


    assert len(
        controls) > 0, f'No controls found for framework "{metadata["name"]}" '
    controls = '\n'.join(controls)
    framework_name = normalize_rule_name(metadata['name'])

    # TODO: Framework subsections
    return FRAMEWORK_TEMPLATE.format(framework_name=framework_name, controls=controls)


def generate_frameworks(regolibrary_path, dst, control_ids):
    """
    Generate frameworks rego files

    :param regolibrary_path: Path to the regolibrary directory
    :param dst: Path to the destination directory
    """
    frameworks_path = path.join(dst, FRAMEWORKS_DIR)
    os.makedirs(frameworks_path, exist_ok=True)

    # Frameworks message rego utility
    with open(path.join(frameworks_path, 'utils.rego'), 'w') as f:
        f.write(FRAMEWORK_MESSAGE_REGO.format())

    # Generate and enrich frameworks rego files
    for file_name in os.listdir(path.join(regolibrary_path, FRAMEWORKS_DIR)):

        # Load metadata
        src_file_path = path.join(regolibrary_path, FRAMEWORKS_DIR, file_name)
        if path.isdir(src_file_path) or not file_name.endswith('.json'):
            continue
        with open(src_file_path) as f:
            metadata = json.load(f)

        # Destination file path
        dst_file_name, _ = path.splitext(file_name)
        dst_file_name = f'{dst_file_name}.rego'
        dst_file_path = path.join(frameworks_path, dst_file_name)

        # Generate rego file
        with open(dst_file_path, 'w') as f:
            f.write(generate_framework(metadata, control_ids))

        # Enrich rego file with metadata
        add_metadata_to_rego(dst_file_path, metadata)


def clear_build_dir(build_dir):
    """
    Remove any file that is not a rego file
    so the `/data.json` will include only wanted data

    :param build_dir: Path to the build directory
    """
    for root, dirs, files in os.walk(build_dir):
        for file in files:
            if not file.endswith('.rego'):
                os.remove(path.join(root, file))


def add_default_settings(regolibrary_path, build_dir):
    """
    Add default settings to the `data.json` file, including the default controls inputs

    :param regolibrary_path: Path to the rego library
    :param build_dir: Path to the build directory
    """
    with open(path.join(regolibrary_path, 'default-config-inputs.json')) as f:
        data = json.load(f)

    bundle_data = data['settings']  # -> Contain only postureControlInputs

    # See controls and frameworks templates
    bundle_data['settings'] = {
        'metadata': True,
        'verbose': False,
    }

    with open(path.join(build_dir, 'data.json'), 'w') as f:
        json.dump(bundle_data, f, indent=2)


def collect_entrypoints(dir) -> list:
    """
    Collect Rego entrypoints, since it seems that the `entrypoint` annotation is not working.

    :param dir: Path to the directory to search for entrypoints

    :return: List of entrypoints
    """
    entry_points = set()
    for root, dirs, files in os.walk(dir):
        for file in files:
            if not file.endswith('.rego'):
                continue
            with open(path.join(root, file)) as f:
                content = f.read()
            package_name = re.search(PACKAGE_REGEX, content).group(1)
            entry_point = package_name.replace('.', '/')
            entry_points.add(entry_point)
    return entry_points


def build_bundles(library_path, dst):
    os.makedirs(dst, exist_ok=True)
    subprocess.run(['opa', 'build', *BUNDLE_ARTIFACTS, '--output',
                    path.join(dst, f'{BUNDLE_NAME}.tar.gz')], cwd=library_path, check=True)

    entrypoints = sorted(collect_entrypoints(library_path))
    flags = [arg for name in entrypoints for arg in ('-e', name)]
    subprocess.run(['opa', 'build', '--prune-unused', '-t', 'wasm', *BUNDLE_ARTIFACTS,
                    '--output', path.join(dst, f'{BUNDLE_NAME}_wasm.tar.gz'), *flags],
                   cwd=library_path, check=True)


def main(library_path, dst):
    """
    Build the rego library bundles

    :param library_path: Path to the rego library
    :param dst: Destination directory
    """
    removed_rules.clear()
    removed_controls.clear()
    with tempfile.TemporaryDirectory() as tempdir:
        # Prepare rules
        copy_modules(library_path, tempdir)
        copy_rules(library_path, tempdir)
        rename_packages(tempdir)
        add_metadata_to_rules(path.join(tempdir, RULES_DIR))
        remove_invalid_rules(path.join(tempdir, RULES_DIR))

        # Prepare controls and frameworks
        control_ids = generate_controls(library_path, tempdir)
        generate_frameworks(library_path, tempdir, control_ids)

        # Set the /data.json file
        clear_build_dir(tempdir)
        add_default_settings(library_path, tempdir)

        build_bundles(tempdir, path.abspath(dst))


def cli():
    parser = argparse.ArgumentParser(
        description="Build regolibrary policy-rules OPA bundles")
    parser.add_argument('regolibrary_path', help='Path to regolibrary')
    parser.add_argument('-o', '--output', help='Output directory', default='.')
    parser.add_argument(
        '--removed-out', help='Output file for removed rules and controls', default=None)
    parser.add_argument(
        '--edit-readme', help='Edit the README.md file', action='store_true')
    args = parser.parse_args()

    main(args.regolibrary_path, path.abspath(args.output))

    print(f'SUCCESS: Bundle created at {args.output}')
    if removed_rules:
        print(f'\nBundles does not support the following rules and controls:')
        print(f'Rules:')
        for rule in removed_rules:
            print(f'\t{rule}')
        print(f'Controls:')
        for control in removed_controls.values():
            print(f'\t{control}')
        if args.removed_out:
            with open(args.removed_out, 'w') as f:
                json.dump({
                    'rules': list(removed_rules),
                    'controls': list(removed_controls.values()),
                }, f, indent=2)

        if args.edit_readme:
            # Add removed rules and controls to the README.md file
            with open(path.join(args.regolibrary_path, 'README.md'), 'r') as f:
                readme = f.read()

            rules_start = "<!-- Start of OPA bundles removed rules -->"
            rules_end = "<!-- End of OPA bundles removed rules -->"
            controls_start = "<!-- Start of OPA bundles removed controls -->"
            controls_end = "<!-- End of OPA bundles removed controls -->"

            # replace using regex
            # rules
            rules = '\n- '.join(removed_rules)
            readme = re.sub(f'{rules_start}.*{rules_end}', f'{rules_start}\n- {rules}\n{rules_end}', readme, flags=re.DOTALL)

            # controls
            ctrls = '\n- '.join(f'{cid} - {name}' for cid, name in removed_controls.items())
            readme = re.sub(f'{controls_start}.*{controls_end}', f'{controls_start}\n- {ctrls}\n{controls_end}', readme, flags=re.DOTALL)

            with open(path.join(args.regolibrary_path, 'README.md'), 'w') as f:
                f.write(readme)


if __name__ == '__main__':
    cli()
