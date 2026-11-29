# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.7 https://workbench.cisecurity.org/sections/1126668/recommendations/1838651

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	flags := split(command, " ")
	i := last_flag_index(flags)
	not flag_is_true(flags[i])

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "Argument --make-iptables-util-chains is not set to true.",
		"alertScore": 3,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": external_obj},
	}
}

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not contains(command, "--make-iptables-util-chains")
	contains(command, "--config")

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)

	# --make-iptables-util-chains defaults to true, so an absent key must not fail this control.
	# Only an explicit false is a violation.
	yamlConfig.makeIPTablesUtilChains == false

	msga := {
		"alertMessage": "Property makeIPTablesUtilChains is not set to true",
		"alertScore": 3,
		"reviewPaths": ["makeIPTablesUtilChains"],
		"failedPaths": ["makeIPTablesUtilChains"],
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

## Host sensor failed to get config file content
deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not contains(command, "--make-iptables-util-chains")
	contains(command, "--config")

	not obj.data.configFile.content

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

# A repeated flag takes its value from the last occurrence on the command line,
# the same way pflag parses it.
last_flag_index(flags) := max({i |
	some i, arg in flags
	split(arg, "=")[0] == "--make-iptables-util-chains"
})

# A bare boolean flag means true, and pflag accepts every true spelling of strconv.ParseBool.
flag_is_true(flag) if {
	trim_prefix(flag, "--make-iptables-util-chains") in {"", "=1", "=t", "=T", "=true", "=TRUE", "=True"}
}

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
