# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.13 https://workbench.cisecurity.org/sections/2633393/recommendations/4262020

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	flags := command_flags(object.get(obj.data, "cmdLine", ""))
	last_flag_index(flags)
	not has_valid_cli_pod_max_pids(flags)

	msga := build_alert(obj, "The effective pod PID limit must be a positive integer (--pod-max-pids is set to an invalid or non-positive value).")
}

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	flags := command_flags(object.get(obj.data, "cmdLine", ""))
	not last_flag_index(flags)
	not has_valid_config_pod_pids_limit(obj, flags)

	msga := build_alert(obj, "Neither argument --pod-max-pids nor podPidsLimit is set to a positive value.")
}

build_alert(obj, msg) := {
	"alertMessage": msg,
	"alertScore": 3,
	"failedPaths": [],
	"fixPaths": [],
	"packagename": "armo_builtins",
	"alertObject": {"externalObjects": json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])},
}

# The command line, split into arguments. Repeated spaces leave no empty ones.
command_flags(command) := [arg | some arg in split(command, " "); arg != ""]

# A repeated flag takes its value from the last occurrence on the command line,
# the same way pflag parses it. The command line takes precedence over the
# config file.
last_flag_index(flags) := max({i |
	some i, arg in flags
	split(arg, "=")[0] == "--pod-max-pids"
})

# The value of the last --pod-max-pids, given as --pod-max-pids=<n> or
# --pod-max-pids <n>.
flag_value(flags) := value if {
	flag := flags[last_flag_index(flags)]
	contains(flag, "=")
	value := substring(flag, count("--pod-max-pids="), -1)
} else := flags[last_flag_index(flags) + 1]

has_valid_cli_pod_max_pids(flags) if {
	value := flag_value(flags)
	limit := to_number(value)
	round(limit) == limit
	limit > 0
}

has_config_flag(flags) if {
	some arg in flags
	split(arg, "=")[0] == "--config"
}

has_valid_config_pod_pids_limit(obj, flags) if {
	has_config_flag(flags)
	decoded_config := base64.decode(obj.data.configFile.content)
	yaml_config := yaml.unmarshal(decoded_config)
	limit := yaml_config.podPidsLimit
	is_number(limit)
	round(limit) == limit
	limit > 0
}

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
