# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msg if {
	some obj in input
	is_api_server(obj)
	result = invalid_flag(obj.spec.containers[0])
	msg := {
		"alertMessage": object.get(result, "alert_message", "kubelet nodes can read objects that are not associated with them"),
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

get_flag_values(cmd, i) := {"path_index": i, "origin": origin, "prefix": "--authorization-mode=", "values": values} if {
	re := " ?--authorization-mode=(.+?)(?: |$)"
	matchs := regex.find_all_string_submatch_n(re, cmd[i], -1)
	count(matchs) == 1
	values := [val | val := split(matchs[0][1], ",")[j]; val != ""]
	origin := matchs[0][0]
}

# The value can also be the next argument: --authorization-mode RBAC
get_flag_values(cmd, i) := {"path_index": i + 1, "origin": cmd[i + 1], "prefix": "", "values": values} if {
	cmd[i] == "--authorization-mode"
	values := [val | some val in split(cmd[i + 1], ","); val != ""]
}

# The API server enables the modes of every --authorization-mode,
# so Node is missing only if no flag includes it.
invalid_flag(container) := result if {
	cmd := get_flags(container)
	flags := [flag | some i, _ in cmd; flag := get_flag_values(cmd, i)]
	not "Node" in [mode | some flag in flags; some mode in flag.values]

	# Adding Node to the first flag is enough
	first := flags[0]
	fixed_modes := concat(",", array.concat(first.values, ["Node"]))
	result := {
		"failed_paths": [flag_path(container, flag.path_index) | some flag in flags],
		"fix_paths": [{
			"path": flag_path(container, first.path_index),
			"value": replace(cmd[first.path_index], first.origin, concat("", [first.prefix, fixed_modes])),
		}],
	}
}

invalid_flag(container) := result if {
	cmd := get_flags(container)
	full_cmd := concat(" ", cmd)
	not contains(full_cmd, "--authorization-mode")
	not config_flag_index(cmd)

	path = append_path(container, 0)
	result = {
		"failed_paths": [],
		"fix_paths": [{
			"path": path,
			"value": "--authorization-mode=Node",
		}],
	}
}

# This rule can't read the file, so it has to be reviewed. No flag is suggested, because
# the API server does not start with both --authorization-config and --authorization-mode.
invalid_flag(container) := result if {
	flags := get_flags(container)
	not contains(concat(" ", flags), "--authorization-mode")
	path := flag_path(container, config_flag_index(flags))
	result := {
		"alert_message": "Node authorization may not be enabled, check the file of --authorization-config",
		"failed_paths": [path],
		"fix_paths": [],
	}
}

# The settings come from a file when the last --authorization-config has a value.
# "_" in a flag name is the same as "-".
config_flag_index(flags) := i if {
	i := max({j |
		some j, arg in flags
		replace(split(arg, "=")[0], "_", "-") == "--authorization-config"
	})
	not has_empty_value(flags, i)
}

has_empty_value(flags, i) if regex.match(`^[^=]+=$`, flags[i])

has_empty_value(flags, i) if {
	not contains(flags[i], "=")
	flags[i + 1] == ""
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
