import json
from operator import itemgetter
import os
import re
import requests

from generate_allcontrols import EXCLUDED_CONTROL_IDS

FRAMEWORK_DIR = "frameworks"
CONTROLS_DIR = "controls"
RULES_DIR = "rules"
ATTACK_TRACKS_DIR = "attack-tracks"
RULES_CHECKED = set()
CONTROLID_TO_FILENAME = {}
RULENAME_TO_RULE_DIR = {}
ATTACK_TRACKS_DICT = {}
k8s_RELEASE_URL = "https://api.github.com/repos/kubernetes/kubernetes/releases"

def ignore_file(file_name: str):
    return file_name.startswith('__')

# validate if each framework has scanning scope and allowed one
def validate_framework_scanning_scope(framework, framework_file):
    allowed_scopes = [["cluster", "file"], ["cluster"], ["cloud"], ["GKE"], ["EKS"], ["AKS"]]
    assert "scanningScope" in framework and framework["scanningScope"] is not None, f"framework {framework_file} has no [\"scanningScope\"] field"
    scanning_scopes = framework["scanningScope"]
    assert "matches" in scanning_scopes and scanning_scopes["matches"] is not None, f"framework {framework_file} has no [\"scanningScope\"][\"matches\"] fields"
    assert scanning_scopes["matches"] in allowed_scopes, f"framework {framework_file} has no allowed scope: {scanning_scopes['matches']}"

# Test that each control ID in a framework file has a corresponding control file in the "controls" directory
def validate_controls_in_framework():
    framework_files = os.listdir(FRAMEWORK_DIR)
    for framework_file in framework_files:
        if ignore_file(framework_file):
            continue
        with open(os.path.join(FRAMEWORK_DIR, framework_file), "r") as f:
            framework = json.load(f)

            validate_framework_scanning_scope(framework, framework_file)

            for control in framework["activeControls"]:
                control_id = control["controlID"]
                # validate control exists and name is according to convention
                assert control_id in CONTROLID_TO_FILENAME, f"No file found for Control ID {control_id}."

# Test that AllControls lists every control in the "controls" directory,
# except the ones deliberately excluded in generate_allcontrols.py
def validate_allcontrols_matches_controls():
    with open(os.path.join(FRAMEWORK_DIR, "allcontrols.json"), "r") as f:
        framework = json.load(f)
    listed = {control["controlID"] for control in framework["activeControls"]}
    missing = sorted(set(CONTROLID_TO_FILENAME) - EXCLUDED_CONTROL_IDS - listed)
    assert not missing, (
        f"AllControls is missing {', '.join(missing)}. Run python3 scripts/generate_allcontrols.py "
        "to regenerate frameworks/allcontrols.json, or, if a control should stay out of AllControls, "
        "add it to EXCLUDED_CONTROL_IDS in that script with a link to the maintainer decision."
    )
    excluded = sorted(listed & EXCLUDED_CONTROL_IDS)
    assert not excluded, (
        f"AllControls lists {', '.join(excluded)}, which EXCLUDED_CONTROL_IDS in "
        "scripts/generate_allcontrols.py keeps out. Run python3 scripts/generate_allcontrols.py to regenerate it."
    )

# validate if each control has scanning scope and allowed one
def validate_control_scanning_scope(control):
    allowed_scopes = [["cluster", "file"], ["cluster"], ["cloud"], ["GKE"], ["EKS"], ["AKS"]]
    controlID=control["controlID"]

    scanning_scopes = control["scanningScope"]
    assert scanning_scopes != None, f"control {controlID} has no [\"scanningScope\"] field"

    scanning_scopes_match = scanning_scopes["matches"]
    assert scanning_scopes != None, f"control {controlID} has no [\"scanningScope\"][\"matches\"] fields"

    scope_allowed_check = False
    for allowed_scope in allowed_scopes:
        if scanning_scopes_match == allowed_scope:
            scope_allowed_check = True
            break
    assert scope_allowed_check == True, f"control {controlID} has no allowed scope"

def extract_sub_steps(step):
    """Recursive function to extract all sub-step names."""
    sub_step_names = set()
    
    # Add the current step's name (if present)
    if "name" in step:
        sub_step_names.add(step["name"])
    
    # Recursively extract names from nested sub-steps
    for sub_step in step.get("subSteps", []):
        sub_step_names.update(extract_sub_steps(sub_step))
    
    return sub_step_names

def fill_attack_track_name_to_categories_map():
    for filename in os.listdir(ATTACK_TRACKS_DIR):
        filepath = os.path.join(ATTACK_TRACKS_DIR, filename)
        if filepath.endswith('.json'):
            with open(filepath, 'r') as file:
                data = json.load(file)
                attack_track_name = data["metadata"]["name"]

                sub_step_names = set()
                sub_step_names.add(data["spec"]["data"]["name"])
                for step in data["spec"]["data"]["subSteps"]:
                    sub_step_names.update(extract_sub_steps(step))
                
                ATTACK_TRACKS_DICT[attack_track_name] = sub_step_names

# validate that if control has attack track attribute, it is a valid attack track and category
def validate_attack_track_attributes(control):
     if "attributes" in control and "attackTracks" in control["attributes"]:
        for track in control["attributes"]["attackTracks"]:
            assert track["attackTrack"] in ATTACK_TRACKS_DICT, f'Invalid attackTrack "{track["attackTrack"]}" in {control.get("controlID")}'
            for category in track.get("categories", []):
                assert category in ATTACK_TRACKS_DICT[track["attackTrack"]], f'Invalid category "{category}" for attackTrack "{track["attackTrack"]}" in {control.get("controlID")}'


# Test that each rule name in a control file has a corresponding rule file in the "rules" directory
def validate_controls():
    control_files = os.listdir(CONTROLS_DIR)
    control_ids = set()
    for control_file in control_files:
        if control_file.endswith('.json'):
            with open(os.path.join(CONTROLS_DIR, control_file), "r") as f:
                control = json.load(f)
                # validate control ID is unique
                control_id = control.get("controlID")
                assert control_id not in control_ids, f"Duplicate control ID {control_id} found in control file {control_file}"
                control_ids.add(control_id)
                # validate all rules in control exist
                for rule_name in control["rulesNames"]:
                    if rule_name in RULES_CHECKED:
                        continue
                    else:
                        assert rule_name in RULENAME_TO_RULE_DIR, f"Rule {rule_name} does not exist"
                        rule_dir = RULENAME_TO_RULE_DIR[rule_name]
                        rule_file = os.path.join(RULES_DIR, rule_dir, "rule.metadata.json")
                        assert os.path.exists(rule_file), f"Rule file {rule_file} does not exist"
                        # If there is another rule with same name as this rule with "-v1" at the end - don't validate it
                        if not os.path.exists(os.path.join(RULES_DIR, rule_dir + "-v1")):
                            validate_tests_dir_for_rule(rule_dir)
                        RULES_CHECKED.add(rule_name)
                validate_control_scanning_scope(control=control)
                validate_attack_track_attributes(control=control)


# Rules that are intentionally exempt from requiring a test/ directory.
# - has-image-signature, verify-image-signature, verify-image-signature-v1: rely on Armo built-in cosign functions not supported in the Go OPA runner.
# - exposed-critical-pods: requires composite external vulnerability scan objects.
# - CVE-2022-23648, CVE-2022-24348, CVE-2022-39328, CVE-2022-47633: legacy CVE rules without test suites.
RULES_EXEMPT_FROM_TESTS = {
    "exposed-critical-pods",
    "has-image-signature",
    "verify-image-signature",
    "verify-image-signature-v1",
}

# Test that each rule directory in the "rules" directory has a non-empty "tests" subdirectory
def validate_tests_dir_for_rule(rule_dir):
    if rule_dir in RULES_EXEMPT_FROM_TESTS:
        return
    tests_dir = os.path.join(RULES_DIR, rule_dir, "test")
    assert os.path.isdir(tests_dir), f"Tests directory {tests_dir} does not exist"
    assert len(os.listdir(tests_dir)) > 0, f"Tests directory {tests_dir} is empty"

def fill_controlID_to_filename_map():
    for filename in os.listdir(CONTROLS_DIR):
        # Load the JSON files
        if filename.endswith('.json'):
            with open(os.path.join(CONTROLS_DIR, filename)) as f1:
                cntl = json.load(f1)
                CONTROLID_TO_FILENAME[cntl['controlID']] = filename

def fill_rulename_to_rule_dir():
    for rule_dir in os.listdir(RULES_DIR):
        if ignore_file(rule_dir):
            continue
        if os.path.exists(os.path.join(RULES_DIR, rule_dir, "rule.metadata.json")):
            with open(os.path.join(RULES_DIR, rule_dir, "rule.metadata.json")) as f1:
                rule = json.load(f1)
                RULENAME_TO_RULE_DIR[rule['name']] = rule_dir

def validate_rules():
    for rule_dir_name in os.listdir(RULES_DIR):
        rule_dir = os.path.join(RULES_DIR, rule_dir_name)
        if not os.path.isdir(rule_dir) or rule_dir_name.startswith("."):
            continue
        
        rule_file_path = os.path.join(RULES_DIR, rule_dir_name, "rule.metadata.json")
        assert os.path.exists(rule_file_path), f"No rule.metadata.json file in {rule_dir_name}"
        with open(rule_file_path) as rule_file:
            data = json.load(rule_file)
            assert data["name"] in RULES_CHECKED, f"rule {data['name']} is not used by any control"

def get_kubernetes_supported_versions():
    try:
        response = requests.get(k8s_RELEASE_URL)
        response.raise_for_status()
    except requests.RequestException as e:
        raise Exception("Failed to fetch Kubernetes releases") from e

    releases = response.json()

    # Order the releases by publication date
    ordered_releases = sorted(releases, key=itemgetter('created_at'), reverse=True)

    supported_versions = []
    for release in ordered_releases:
        if not release['draft'] and not release['prerelease']:
            tag_name = release['tag_name']
            if all(x not in tag_name for x in ['alpha', 'beta', 'rc']):
                major_minor_version = '.'.join(tag_name.lstrip('v').split('.')[:2])
                if major_minor_version not in supported_versions:
                    supported_versions.append(major_minor_version)

        # we are taking 5 since smaller versions might have updates after the latest major.minor version
        if len(supported_versions) == 5:
            break

    if not supported_versions:
        raise Exception("No supported Kubernetes versions found.")

    # Sort the versions in descending order as strings
    sorted_versions = sorted(supported_versions, reverse=True)

    # Get the top 3 versions
    top_3_versions = sorted_versions[:3]

    return top_3_versions

OUTDATED_K8S_VERSION_DIR = os.path.join(RULES_DIR, "outdated-k8s-version")


def rego_supported_k8s_versions(rego_content):
    """Return the supported minors listed in outdated-k8s-version/raw.rego, e.g. ["v1.38", "v1.37", "v1.36"]."""
    versions_pattern = re.compile(r'supported_k8s_versions := \["(v[0-9]+\.[0-9]+)", "(v[0-9]+\.[0-9]+)", "(v[0-9]+\.[0-9]+)"\]')
    match = versions_pattern.search(rego_content)
    if not match:
        raise Exception("Could not find the supported Kubernetes versions in the Rego file.")
    return list(match.groups())


def validate_outdated_k8s_version_boundary_fixtures():
    """
    The two versions whose result changes when the supported list moves are the
    newest supported minor and the minor just below the window. Check that the
    rule's boundary fixtures use exactly those, so a version bump that does not
    move them fails here instead of leaving them untested.
    """
    with open(os.path.join(OUTDATED_K8S_VERSION_DIR, "raw.rego")) as f:
        minors = sorted(int(v.split(".")[1]) for v in rego_supported_k8s_versions(f.read()))
    cases = {
        "pass-newest-supported": (f"v1.{minors[-1]}", False),
        "fail-just-outside-window": (f"v1.{minors[0] - 1}", True),
    }
    for case, (minor, outdated) in cases.items():
        case_dir = os.path.join(OUTDATED_K8S_VERSION_DIR, "test", case)
        with open(os.path.join(case_dir, "input", "node.json")) as f:
            kubelet_version = json.load(f)["status"]["nodeInfo"]["kubeletVersion"]
        with open(os.path.join(case_dir, "expected.json")) as f:
            expected = json.load(f)
        assert kubelet_version.startswith(minor + "."), \
            f"{case_dir}: kubeletVersion {kubelet_version} should be a {minor} version, the boundary for the supported versions in raw.rego"
        assert bool(expected) == outdated, \
            f"{case_dir}: expected.json should {'contain a finding' if outdated else 'be empty'} for {kubelet_version}"


def validate_k8s_supported_versions_in_rego():
    # Step 1: Get the latest supported Kubernetes versions
    api_versions = get_kubernetes_supported_versions()

    # Step 2 & 3: Check the Rego file and compare
    # Read the rego file
    file_path = os.path.join("rules/outdated-k8s-version/raw.rego")
    try:
        with open(file_path, 'r') as file:
            rego_content = file.read()
    except FileNotFoundError:
        raise Exception(f"File {file_path} not found.")
    
    file_versions = rego_supported_k8s_versions(rego_content)
    # Format the API versions to match the Rego file format
    formatted_api_versions = ['v' + version for version in api_versions]
    
    # Compare the versions from the API with those in the file
    if set(formatted_api_versions) != set(file_versions):
        raise Exception(f"The Rego file's (outdated-k8s-version/raw.rego) supported Kubernetes versions: {file_versions} do not match the latest Kubernetes supported versions: {formatted_api_versions} from {k8s_RELEASE_URL}. Please update the Rego file: rules/outdated-k8s-version/raw.rego")
    else:
        print("The rule: outdated-k8s-version/raw.rego contains the correct latest supported Kubernetes versions.")

if __name__ == "__main__":
    fill_rulename_to_rule_dir()
    fill_controlID_to_filename_map()
    fill_attack_track_name_to_categories_map()
    validate_controls_in_framework()
    validate_allcontrols_matches_controls()
    validate_controls()
    validate_rules()
    validate_outdated_k8s_version_boundary_fixtures()
    validate_k8s_supported_versions_in_rego()
