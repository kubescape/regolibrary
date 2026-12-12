# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.5 https://workbench.cisecurity.org/sections/1126668/recommendations/1838646

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	flags := command_flags(command)
	timeout_is_zero(flag_value(flags, last_flag_index(flags)))

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "Timeouts on streaming connections are enabled",
		"alertScore": 3,
		"reviewPaths": [],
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
	timeout_is_zero(yamlConfig.streamingConnectionIdleTimeout)

	msga := {
		"alertMessage": "Timeouts on streaming connections are enabled",
		"alertScore": 3,
		"reviewPaths": ["streamingConnectionIdleTimeout"],
		"failedPaths": ["streamingConnectionIdleTimeout"],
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
		"alertScore": 3,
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
# the same way pflag parses it. The kubelet normalizes "_" to "-" in flag names
# (WordSepNormalizeFunc), so every spelling, mixed ones included, such as
# --streaming_connection-idle-timeout, is the same flag. Normalize each name
# before comparing.
last_flag_index(flags) := max({i |
	some i, arg in flags
	replace(split(arg, "=")[0], "_", "-") == "--streaming-connection-idle-timeout"
})

# The value given as --streaming-connection-idle-timeout=<value> or as the
# next argument.
flag_value(flags, i) := substring(flags[i], indexof(flags[i], "=") + 1, -1) if {
	contains(flags[i], "=")
} else := flags[i + 1]

# The flag and streamingConnectionIdleTimeout are Go durations, such as 0, 0s,
# 4h or 0.5h. Only a zero duration disables the timeout, so compare the parsed
# value rather than the text. The config field is a metav1.Duration string; a
# bare number 0 is also reported.
timeout_is_zero(value) if {
	is_string(value)
	time.parse_duration_ns(value) == 0
}

timeout_is_zero(0)

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
