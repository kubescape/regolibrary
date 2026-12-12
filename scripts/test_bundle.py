"""Build the catalog with the public CLI and exercise both standalone artifacts."""

import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

import yaml

from bundle import BUNDLE_NAME, normalize_rule_name


ROOT = Path(__file__).resolve().parents[1]


def catalog(directory):
    return [json.loads(file.read_text()) for file in (ROOT / directory).glob('*.json')]


class TestPolicyBundles(unittest.TestCase):
    def test_full_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'bundle output'
            report = Path(directory) / 'removed.json'
            subprocess.run([sys.executable, 'scripts/bundle.py', '.', '-o', output,
                            '--removed-out', report], cwd=ROOT, check=True)
            removed = json.loads(report.read_text())
            self.assertIn('has-image-signature', removed['rules'])

            controls = catalog('controls')
            frameworks = catalog('frameworks')
            supported = {c['controlID']: c['name'] for c in controls
                         if set(c['rulesNames']).isdisjoint(removed['rules'])}
            self.assertCountEqual(removed['controls'], [c['name'] for c in controls
                                                        if c['controlID'] not in supported])
            expected = {f'armo_builtins/controls/{normalize_rule_name(cid)}' for cid in supported}
            expected.update(f"armo_builtins/frameworks/{normalize_rule_name(f['name'])}" for f in frameworks)
            for file in (ROOT / 'rules').glob('*/rule.metadata.json'):
                name = json.loads(file.read_text())['name']
                if name not in removed['rules']:
                    for part in ('raw', 'filter'):
                        if file.with_name(f'{part}.rego').is_file():
                            expected.add(f'armo_builtins/rules/{normalize_rule_name(name)}/{part}')

            wasm = output / f'{BUNDLE_NAME}_wasm.tar.gz'
            # Strip residual Rego so only the compiled module can answer the query.
            wasm_only = output / 'wasm-only.tar.gz'
            with tarfile.open(wasm) as archive, tarfile.open(wasm_only, 'w:gz') as compiled:
                for name in ('/.manifest', '/policy.wasm', '/data.json'):
                    compiled.addfile(archive.getmember(name), archive.extractfile(name))
                self.assertEqual(archive.extractfile('/policy.wasm').read(4), b'\0asm')
                manifest = json.load(archive.extractfile('/.manifest'))
                entries = {entry['entrypoint'] for entry in manifest['wasm']}
                self.assertEqual({name for name in entries if name.startswith((
                    'armo_builtins/controls/', 'armo_builtins/frameworks/', 'armo_builtins/rules/'
                ))}, expected)

            worker = ROOT / 'rules/agent-runtime-image-digests/test/worker-tag-v1/input/resource.yaml'
            inputs = [yaml.safe_load(worker.read_text()), {
                'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'sample'},
                'spec': {'initContainers': [{'env': [{'name': 'EXAMPLE', 'value': 'JWT example'}]}]},
            }]
            query = '''{
                "modern": object.keys(data.armo_builtins.frameworks.AgentRuntimeHardening.deny.results),
                "legacy": object.keys(data.armo_builtins.frameworks.YAML_scanning.deny.results),
                "patched": data.armo_builtins.frameworks.ISM.deny.results.C_0013.name,
                "paths": data.armo_builtins.frameworks.AgentRuntimeHardening.deny.results.C_0312.results[0].failedPaths,
                "splitRule": [p | f := data.armo_builtins.rules.rule_credentials_in_env_var.raw.deny[_]; p := f.failedPaths[_]]
            }'''
            by_name = {f['name']: f for f in frameworks}
            modern = {c['controlID'] for c in by_name['AgentRuntimeHardening']['activeControls']}
            legacy = set(by_name['YAML-scanning']['controlsNames'])
            patch = next(c['patch'] for c in by_name['ISM']['activeControls'] if c['controlID'] == 'C-0013')
            for bundle in (output / f'{BUNDLE_NAME}.tar.gz', wasm_only):
                with self.subTest(bundle=bundle.name):
                    result = subprocess.check_output(
                        ['opa', 'eval', '--fail', '-f', 'raw', '-b', bundle, '--stdin-input', query],
                        input=json.dumps(inputs), text=True)
                    actual = json.loads(result)
                    self.assertCountEqual(actual['modern'], [normalize_rule_name(cid) for cid in modern & supported.keys()])
                    self.assertCountEqual(actual['legacy'], [normalize_rule_name(cid) for cid, name in supported.items() if name in legacy])
                    self.assertEqual(actual['patched'], patch['name'])
                    self.assertEqual(actual['paths'], ['spec.workerImage'])
                    self.assertIn('spec.initContainers[0].env[0].value', actual['splitRule'])


if __name__ == '__main__':
    unittest.main()
