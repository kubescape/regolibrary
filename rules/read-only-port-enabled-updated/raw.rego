# regal ignore:directory-package-mismatch 
package armo_builtins

import rego.v1

# CIS 4.2.4 https://workbench.cisecurity.org/sections/1126668/recommendations/1838645

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	flags := command_flags(command)
	last_flag_index(flags)
	not port_disabled(flag_value(flags))

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "kubelet read-only port is not disabled",
		"alertScore": 4,
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": external_obj,
	}
}

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine
	not last_flag_index(command_flags(command))
	contains(command, "--config")

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)

	yamlConfig.readOnlyPort
	not yamlConfig.readOnlyPort == 0

	msga := {
		"alertMessage": "kubelet read-only port is not disabled",
		"alertScore": 4,
		"reviewPaths": ["readOnlyPort"],
		"failedPaths": ["readOnlyPort"],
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
		"alertScore": 4,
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
# the same way pflag parses it. The command line takes precedence over the
# config file.
last_flag_index(flags) := max({i |
	some i, arg in flags
	split(arg, "=")[0] == "--read-only-port"
})

# The value of the last --read-only-port, given as --read-only-port=<port> or
# --read-only-port <port>.
flag_value(flags) := value if {
	flag := flags[last_flag_index(flags)]
	contains(flag, "=")
	value := substring(flag, count("--read-only-port="), -1)
} else := flags[last_flag_index(flags) + 1]

port_disabled(value) if to_number(value) == 0

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
