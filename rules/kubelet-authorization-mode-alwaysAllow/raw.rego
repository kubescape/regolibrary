# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.2 https://workbench.cisecurity.org/sections/1126668/recommendations/1838640

# has cli
deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	flags := command_flags(command)
	last_flag_index(flags)
	flag_value(flags) == "AlwaysAllow"

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "Anonymous requests are enabled",
		"alertScore": 10,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": external_obj},
	}
}

# has config
deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not last_flag_index(command_flags(command))
	contains(command, "--config")

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)
	yamlConfig.authorization.mode == "AlwaysAllow"

	msga := {
		"alertMessage": "Anonymous requests are enabled",
		"alertScore": 10,
		"reviewPaths": ["authorization.mode"],
		"failedPaths": ["authorization.mode"],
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

# has no config and cli
deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not last_flag_index(command_flags(command))
	not contains(command, "--config")

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])
	msga := {
		"alertMessage": "Anonymous requests are enabled",
		"alertScore": 10,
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

	not last_flag_index(command_flags(command))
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

# The command line, split into arguments. Repeated spaces leave no empty ones.
command_flags(command) := [arg | some arg in split(command, " "); arg != ""]

# A repeated flag takes its value from the last occurrence on the command line,
# the same way pflag parses it. The command line takes precedence over the
# config file.
last_flag_index(flags) := max({i |
	some i, arg in flags
	split(arg, "=")[0] == "--authorization-mode"
})

# The value of the last --authorization-mode, given as
# --authorization-mode=<mode> or --authorization-mode <mode>.
flag_value(flags) := value if {
	flag := flags[last_flag_index(flags)]
	contains(flag, "=")
	value := substring(flag, count("--authorization-mode="), -1)
} else := flags[last_flag_index(flags) + 1]

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
