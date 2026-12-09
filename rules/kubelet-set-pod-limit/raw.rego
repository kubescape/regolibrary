# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.13 https://workbench.cisecurity.org/sections/2633393/recommendations/4262020

deny contains msga if {
	kubelet_info := input[_]
	kubelet_info.kind == "KubeletInfo"
	kubelet_info.apiVersion == "hostdata.kubescape.cloud/v1beta0"
	command := kubelet_info.data.cmdLine

	not has_valid_pod_max_pids(kubelet_info, command)

	external_obj := json.filter(kubelet_info, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "Neither argument --pod-max-pids nor podPidsLimit is set.",
		"alertScore": 3,
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": external_obj},
	}
}

# CLI takes precedence over config when the flag is present (last-flag-wins).
has_valid_pod_max_pids(_, command) if {
	cli_limit := cli_pod_max_pids(command)
	is_valid_limit(cli_limit)
}

has_valid_pod_max_pids(kubelet_info, command) if {
	not cli_flag_present(command)
	has_valid_config_limit(kubelet_info)
}

cli_flag_present(command) if {
	some arg in split(command, " ")
	flag_name(arg) == "--pod-max-pids"
}

cli_pod_max_pids(command) := value if {
	flags := split(command, " ")
	indices := {i |
		some i, arg in flags
		flag_name(arg) == "--pod-max-pids"
	}
	count(indices) > 0
	i := max(indices)
	value := flag_value(flags, i)
}

flag_name(arg) := split(arg, "=")[0]

flag_value(flags, i) := trim_prefix(flags[i], "--pod-max-pids=") if {
	startswith(flags[i], "--pod-max-pids=")
}

flag_value(flags, i) := flags[i + 1] if {
	flags[i] == "--pod-max-pids"
	i + 1 < count(flags)
}

flag_value(flags, i) := "" if {
	flags[i] == "--pod-max-pids"
	i + 1 >= count(flags)
}

has_valid_config_limit(kubelet_info) if {
	content := object.get(kubelet_info.data, ["configFile", "content"], "")
	content != ""
	decoded := base64.decode(content)
	yamlConfig := yaml.unmarshal(decoded)
	is_object(yamlConfig)
	is_valid_limit(object.get(yamlConfig, "podPidsLimit", null))
}

# Fallback for malformed YAML where yaml.unmarshal does not return an object.
has_valid_config_limit(kubelet_info) if {
	content := object.get(kubelet_info.data, ["configFile", "content"], "")
	content != ""
	decoded := base64.decode(content)
	not yaml_is_object(decoded)
	some line in split(decoded, "\n")
	regex.match(`^podPidsLimit\s*:\s*"?0*[1-9][0-9]*"?\s*$`, trim_space(line))
}

yaml_is_object(decoded) if {
	is_object(yaml.unmarshal(decoded))
}

is_valid_limit(value) if {
	is_number(value)
	value > 0
}

is_valid_limit(value) if {
	is_string(value)
	regex.match(`^0*[1-9][0-9]*$`, value)
}
