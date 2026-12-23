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

	msga := build_alert(obj, "The effective pod PID limit must be a positive integer: --pod-max-pids takes precedence over podPidsLimit and is set to an invalid or non-positive value.")
}

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	flags := command_flags(object.get(obj.data, "cmdLine", ""))
	not last_flag_index(flags)
	has_config_flag(flags)
	config_document(obj)
	not has_valid_config_pod_pids_limit(obj)

	msga := build_alert(obj, "Neither argument --pod-max-pids nor podPidsLimit is set to a positive value.")
}

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	flags := command_flags(object.get(obj.data, "cmdLine", ""))
	not last_flag_index(flags)
	has_config_flag(flags)
	not config_document(obj)

	msga := build_alert(obj, "The kubelet configuration file content is unavailable, so podPidsLimit cannot be checked. --pod-max-pids is not set; verify the PID limit manually.")
}

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	flags := command_flags(object.get(obj.data, "cmdLine", ""))
	not last_flag_index(flags)
	not has_config_flag(flags)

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
# config file. The kubelet reads underscores in a flag name as dashes
# (WordSepNormalizeFunc).
last_flag_index(flags) := max({i |
	some i, arg in flags
	replace(split(arg, "=")[0], "_", "-") == "--pod-max-pids"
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

has_valid_config_pod_pids_limit(obj) if {
	limit := config_document(obj).podPidsLimit
	is_number(limit)
	round(limit) == limit
	limit > 0
}

# The kubelet configuration as a YAML mapping, decoded from the host sensor payload.
# Undefined when the content is missing, is not valid base64, or does not decode to a
# mapping: the effective limit is then unknown rather than absent.
config_document(obj) := doc if {
	content := object.get(obj.data, "configFile", {}).content
	is_string(content)
	content != ""
	doc := yaml.unmarshal(base64.decode(content))
	is_object(doc)
}

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
