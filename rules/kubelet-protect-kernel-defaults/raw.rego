# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.6 https://workbench.cisecurity.org/sections/1126668/recommendations/1838648

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	flags := split(command, " ")
	i := last_flag_index(flags)
	not flag_is_true(flags[i])

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "Argument --protect-kernel-defaults is not set to true.",
		"alertScore": 2,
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

	not contains(command, "--protect-kernel-defaults")
	contains(command, "--config")

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)
	not yamlConfig.protectKernelDefaults == true

	msga := {
		"alertMessage": "Property protectKernelDefaults is not set to true",
		"alertScore": 2,
		"reviewPaths": ["protectKernelDefaults"],
		"failedPaths": ["protectKernelDefaults"],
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

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not contains(command, "--protect-kernel-defaults")
	not contains(command, "--config")

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "Argument --protect-kernel-defaults is not set to true.",
		"alertScore": 2,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": external_obj},
	}
}

## Host sensor failed to get config file content
deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not contains(command, "--protect-kernel-defaults")
	contains(command, "--config")

	not obj.data.configFile.content

	msga := {
		"alertMessage": "Failed to analyze config file",
		"alertScore": 2,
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
	split(arg, "=")[0] == "--protect-kernel-defaults"
})

# A bare boolean flag means true, and pflag accepts every true spelling of strconv.ParseBool.
flag_is_true(flag) if {
	trim_prefix(flag, "--protect-kernel-defaults") in {"", "=1", "=t", "=T", "=true", "=TRUE", "=True"}
}

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
