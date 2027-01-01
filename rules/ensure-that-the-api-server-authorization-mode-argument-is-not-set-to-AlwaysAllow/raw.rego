# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msg if {
	some obj in input
	is_api_server(obj)
	result = invalid_flag(obj.spec.containers[0])
	msg := {
		"alertMessage": "AlwaysAllow authorization mode is enabled",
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

# The value can also be the next argument: --authorization-mode AlwaysAllow
get_flag_values(cmd, i) := {"path_index": i + 1, "origin": cmd[i + 1], "prefix": "", "values": values} if {
	cmd[i] == "--authorization-mode"
	values := [val | some val in split(cmd[i + 1], ","); val != ""]
}

# The API server enables the modes of every --authorization-mode,
# so each one that includes AlwaysAllow fails.
invalid_flag(container) := result if {
	cmd := get_flags(container)
	flags := [flag |
		some i, _ in cmd
		flag := get_flag_values(cmd, i)
		"AlwaysAllow" in flag.values
	]
	count(flags) > 0

	result := {
		"failed_paths": [flag_path(container, flag.path_index) | some flag in flags],
		"fix_paths": [fix |
			some flag in flags
			fix := {
				"path": flag_path(container, flag.path_index),
				"value": replace(cmd[flag.path_index], flag.origin, get_fixed_flag(flag)),
			}
		],
	}
}

get_fixed_flag(flag) := concat("", [flag.prefix, get_fixed_value([val | some val in flag.values; val != "AlwaysAllow"])])

# If no authorization-mode, set it to RBAC, as recommended by CIS
get_fixed_value(values) := "RBAC" if count(values) == 0

get_fixed_value(values) := concat(",", values) if count(values) > 0

# Combine command and args so flags are detected regardless of where the
# distribution places them. kubeadm puts flags in command; RKE2/k3s keep
# command as ["kube-apiserver"] and pass all flags via args.
get_flags(container) := array.concat(container.command, [arg | arg := container.args[_]])

# Map an index into the combined command+args list back to the real path, so
# findings on RKE2/k3s point at args[j] instead of a non-existent command[i].
flag_path(container, i) := sprintf("spec.containers[0].command[%d]", [i]) if {
	i < count(container.command)
} else := sprintf("spec.containers[0].args[%d]", [i - count(container.command)])
