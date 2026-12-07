import unittest
from importlib import import_module
from unittest.mock import patch


generator = import_module("mk-generator")


class HostSensorPrerequisiteTests(unittest.TestCase):
    @patch.object(generator, "get_frameworks_for_control", return_value=[])
    def test_generated_prerequisite(self, _frameworks):
        cases = [
            ([{"attributes": {"hostSensorRule": "true"}}], True),
            ([{"attributes": {"hostSensorRule": True}}], True),
            ([{"attributes": {"hostSensorRule": "false"}}], False),
            ([{"attributes": {"hostSensorRule": False}}], False),
            ([{"attributes": {}}], False),
            ([{}], False),
            ([{"attributes": {"hostSensorRule": "true"}},
              {"attributes": {"hostSensorRule": "false"}}], True),
        ]
        for rules, expected in cases:
            with self.subTest(rules=rules):
                page = generator.create_md_for_control({
                    "controlID": "C-0001", "name": "Example", "baseScore": 1,
                    "description": "Example control", "rules": rules,
                })
                self.assertEqual("Run Kubescape with host sensor" in page, expected)


if __name__ == "__main__":
    unittest.main()
