# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.11 https://workbench.cisecurity.org/sections/1126668/recommendations/1838656
#
# The RotateKubeletServerCertificate feature gate has been beta and enabled by
# default since Kubernetes 1.12, and the control's own default_value records
# that rotation is enabled by default. CIS therefore audits for an explicit
# disable: a node passes when the gate is absent, and fails only when it is set
# to false. An absent gate must not fail this control.

## Feature gate explicitly disabled on the kubelet command line
deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	is_feature_gate_disabled_via_cli(command)

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "RotateKubeletServerCertificate is set to false",
		"alertScore": 6,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": external_obj},
	}
}

## Feature gate explicitly disabled in the kubelet config file
deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not is_feature_gate_set_via_cli(command)

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)

	yamlConfig.featureGates.RotateKubeletServerCertificate == false

	msga := {
		"alertMessage": "Property featureGates.RotateKubeletServerCertificate is set to false",
		"alertScore": 6,
		"reviewPaths": ["featureGates.RotateKubeletServerCertificate"],
		"failedPaths": ["featureGates.RotateKubeletServerCertificate"],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": {
			"apiVersion": obj.apiVersion,
			"kind": obj.kind,
			"metadata": obj.metadata,
			"data": {"configFile": {"content": decodedConfigContent}},
		}},
	}
}

## Host sensor failed to get config file content, or the content cannot be parsed
deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not is_feature_gate_set_via_cli(command)
	contains(command, "--config")

	not config_file_parses(obj)

	msga := {
		"alertMessage": "Failed to analyze config file",
		"alertScore": 6,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": {
			"apiVersion": obj.apiVersion,
			"kind": obj.kind,
			"metadata": obj.metadata,
			"data": obj.data,
		}},
	}
}

config_file_parses(obj) if {
	_ = yaml.unmarshal(base64.decode(obj.data.configFile.content))
}

## Inner rules
is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}

# The values assigned to RotateKubeletServerCertificate in --feature-gates, in
# command-line order. Handles both "--feature-gates=A=true,B=false" and
# "--feature-gates A=true,B=false", so the gate is only matched where it
# actually configures a feature gate.
gate_values(command) := [assignment[2] |
	some assignment in sort(gate_assignments(command))
]

gate_assignments(command) := {[i, j, trim_space(substring(gate, indexof(gate, "=") + 1, -1))] |
	args := regex.split(` +`, command)
	some i, arg in args
	gates := feature_gates_value(args, i, arg)
	some j, gate in split(gates, ",")
	contains(gate, "=")
	trim_space(substring(gate, 0, indexof(gate, "="))) == "RotateKubeletServerCertificate"
}

# The kubelet normalizes "_" to "-" in flag names (WordSepNormalizeFunc), so
# --feature_gates is the same flag.
feature_gates_value(_, _, arg) := trim_prefix(arg, prefix) if {
	some prefix in {"--feature-gates=", "--feature_gates="}
	startswith(arg, prefix)
}

feature_gates_value(args, i, arg) := args[i + 1] if {
	arg in {"--feature-gates", "--feature_gates"}
}

# The kubelet parses each gate value with strconv.ParseBool, and a later
# assignment of the same gate overrides an earlier one, within one
# --feature-gates and across repeated flags.
is_feature_gate_set_via_cli(command) if {
	count(gate_values(command)) > 0
}

is_feature_gate_disabled_via_cli(command) if {
	values := gate_values(command)
	values[count(values) - 1] in {"0", "f", "F", "false", "FALSE", "False"}
}
