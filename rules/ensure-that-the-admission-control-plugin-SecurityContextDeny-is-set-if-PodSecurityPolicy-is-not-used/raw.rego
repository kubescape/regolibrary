# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msg if {
	some obj in input
	is_api_server(obj)
	result = invalid_flag(obj.spec.containers[0])
	msg := {
		"alertMessage": "The SecurityContextDeny addmission controller is not enabled. This could allow for privilege escalation in the cluster",
		"alertScore": 2,
		"reviewPaths": result.failed_paths,
		"failedPaths": result.failed_paths,
		"fixPaths": result.fix_paths,
		"packagename": "armo_builtins",
		"alertObject": {"k8sApiObjects": [obj]},
	}
}

is_api_server(obj) if {
	obj.apiVersion == "v1"
	obj.kind == "Pod"
	obj.metadata.namespace == "kube-system"
	count(obj.spec.containers) == 1
	count(obj.spec.containers[0].command) > 0
	endswith(obj.spec.containers[0].command[0], "kube-apiserver")
}

get_flag_values(cmd, i) := {"path_index": i, "origin": origin, "prefix": "--enable-admission-plugins=", "values": values} if {
	re := " ?--enable-admission-plugins=(.*?)(?: |$)"
	matchs := regex.find_all_string_submatch_n(re, cmd[i], -1)
	count(matchs) == 1
	values := plugin_names(matchs[0][1])
	origin := matchs[0][0]
}

# The value can also be the next argument
get_flag_values(cmd, i) := {"path_index": i + 1, "origin": cmd[i + 1], "prefix": "", "values": values} if {
	cmd[i] == "--enable-admission-plugins"
	values := plugin_names(cmd[i + 1])
}

# The API server reads the list as CSV, so a name can be in double quotes
plugin_names(list) := [name |
	some quoted_name in split(list, ",")
	name := trim(quoted_name, "\"")
	name != ""
]

# The API server enables the plugins of every --enable-admission-plugins,
# so the missing plugin is added to the last one.
invalid_flag(container) := result if {
	cmd := get_flags(container)
	flags := [flag | some i, _ in cmd; flag := get_flag_values(cmd, i)]
	enabled := {plugin | plugin := flags[_].values[_]}

	# value check
	not "SecurityContextDeny" in enabled
	not "PodSecurityPolicy" in enabled

	# get fixed and failed paths
	last := flags[count(flags) - 1]
	fixed_flag := concat("", [last.prefix, concat(",", array.concat(last.values, ["SecurityContextDeny"]))])
	path := flag_path(container, last.path_index)

	result := {
		"failed_paths": [path],
		"fix_paths": [{
			"path": path,
			"value": replace(cmd[last.path_index], last.origin, fixed_flag),
		}],
	}
}

invalid_flag(container) := result if {
	cmd := get_flags(container)
	full_cmd := concat(" ", cmd)
	not contains(full_cmd, "--enable-admission-plugins")

	path = append_path(container, 0)
	result = {
		"failed_paths": [],
		"fix_paths": [{
			"path": path,
			"value": "--enable-admission-plugins=SecurityContextDeny",
		}],
	}
}

# Combine command and args so flags are detected regardless of where the
# distribution places them. kubeadm puts flags in command; RKE2/k3s keep
# command as ["kube-apiserver"] and pass all flags via args.
get_flags(container) := array.concat(container.command, [arg | arg := container.args[_]])

# Map an index into the combined command+args list back to the real path, so
# findings on RKE2/k3s point at args[j] instead of a non-existent command[i].
flag_path(container, i) := sprintf("spec.containers[0].command[%d]", [i]) if {
	i < count(container.command)
} else := sprintf("spec.containers[0].args[%d]", [i - count(container.command)])

# Path at which to add the k-th missing flag. RKE2/k3s carry flags in args,
# kubeadm in command, so the fix must target whichever array the container uses.
append_path(container, k) := sprintf("spec.containers[0].args[%d]", [count([arg | arg := container.args[_]]) + k]) if {
	count([arg | arg := container.args[_]]) > 0
} else := sprintf("spec.containers[0].command[%d]", [count(container.command) + k])
