# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.9 https://workbench.cisecurity.org/sections/1126668/recommendations/1838656

# --event-qps takes precedence over eventRecordQPS in the config file
deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	to_number(flag_value(command_flags(obj.data.cmdLine))) == 0

	msga := {
		"alertMessage": "Value of the --event-qps argument is set to 0",
		"alertScore": 2,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])},
	}
}

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not last_flag_index(command_flags(command))
	contains(command, "--config")

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)
	yamlConfig.eventRecordQPS == 0

	msga := {
		"alertMessage": "Value of the eventRecordQPS argument is set to 0",
		"alertScore": 2,
		"reviewPaths": ["eventRecordQPS"],
		"failedPaths": ["eventRecordQPS"],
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

	not last_flag_index(command_flags(command))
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

# The command line, split into arguments. Repeated spaces leave no empty ones.
command_flags(command) := [arg | some arg in split(command, " "); arg != ""]

# A repeated flag takes its value from the last occurrence on the command line,
# the same way pflag parses it. The kubelet reads underscores in a flag name as
# dashes (WordSepNormalizeFunc).
last_flag_index(flags) := max({i |
	some i, arg in flags
	replace(split(arg, "=")[0], "_", "-") == "--event-qps"
})

# The value of the last --event-qps, given as --event-qps=<n> or --event-qps <n>.
flag_value(flags) := value if {
	flag := flags[last_flag_index(flags)]
	contains(flag, "=")
	value := substring(flag, indexof(flag, "=") + 1, -1)
} else := flags[last_flag_index(flags) + 1]

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
