# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msg if {
	some obj in input
	is_api_server(obj)
	result = invalid_flag(obj.spec.containers[0])
	msg := {
		"alertMessage": result.alert,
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

# pflag accepts the value after "=" or as the next argument, and uses the last
# occurrence of a repeated flag.
last_maxage_index(cmd) := max({i |
	some i, arg in cmd
	split(arg, "=")[0] == "--audit-log-maxage"
})

get_flag_value(cmd) := {"index": i, "value": value, "fixed": "--audit-log-maxage=30"} if {
	i := last_maxage_index(cmd)
	startswith(cmd[i], "--audit-log-maxage=")
	value := to_number(trim_prefix(cmd[i], "--audit-log-maxage="))
}

get_flag_value(cmd) := {"index": i + 1, "value": value, "fixed": "30"} if {
	i := last_maxage_index(cmd)
	cmd[i] == "--audit-log-maxage"
	value := to_number(cmd[i + 1])
}

invalid_flag(container) := result if {
	cmd := get_flags(container)
	flag = get_flag_value(cmd)
	flag.value < 30
	path = flag_path(container, flag.index)
	result = {
		"alert": sprintf("Audit log retention period is %v days, which is too small (should be at least 30 days)", [flag.value]),
		"failed_paths": [path],
		"fix_paths": [{"path": path, "value": flag.fixed}],
	}
}

invalid_flag(container) := result if {
	cmd := get_flags(container)
	full_cmd = concat(" ", cmd)
	not contains(full_cmd, "--audit-log-maxage")
	result = {
		"alert": "Audit log retention period is not set",
		"failed_paths": [],
		"fix_paths": [{
			"path": append_path(container, 0),
			"value": "--audit-log-maxage=30",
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
