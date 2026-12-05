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

# pflag keeps the last occurrence of a repeated flag, so that is the value
# the API server runs with.
invalid_flag(container) := result if {
	cmd := get_flags(container)
	i := last_flag_index(cmd)
	value := flag_value(cmd, i)
	not at_least(value, 10)
	result = {
		"alert": too_small_alert(value),
		"failed_paths": [flag_path(container, i)],
		"fix_paths": [value_fix(container, cmd, i)],
	}
}

invalid_flag(container) := result if {
	cmd := get_flags(container)
	not has_flag(cmd)
	path = append_path(container, 0)
	result = {
		"alert": "Audit log max backup is not set",
		"failed_paths": [path],
		"fix_paths": [{"path": path, "value": "--audit-log-maxbackup=YOUR_VALUE"}],
	}
}

has_flag(cmd) if {
	some arg in cmd
	split(arg, "=")[0] == "--audit-log-maxbackup"
}

last_flag_index(cmd) := max({i |
	some i, arg in cmd
	split(arg, "=")[0] == "--audit-log-maxbackup"
})

# The value is given as --audit-log-maxbackup=<n> or --audit-log-maxbackup <n>.
flag_value(cmd, i) := substring(cmd[i], count("--audit-log-maxbackup="), -1) if {
	contains(cmd[i], "=")
} else := cmd[i + 1] if {
	i + 1 < count(cmd)
} else := ""

at_least(value, minimum) if parse_int(value) >= minimum

too_small_alert(value) := sprintf("Audit log max backup is %v, which is too small (should be at least 10)", [n]) if {
	n := parse_int(value)
} else := "Audit log max backup has no valid value (should be at least 10)"

# kube-apiserver reads the value with pflag, which calls
# strconv.ParseInt(value, 0, 64): 0x is hex, 0b binary, 0o or a leading 0
# octal, and _ can separate digits. So 010 is 8, not 10.
parse_int(value) := sign(value) * digits_value(base, digits) if {
	regex.match(`^[+-]?(0[xX](_?[0-9a-fA-F])+|0[bB](_?[01])+|0[oO](_?[0-7])+|0(_?[0-7])*|[1-9](_?[0-9])*)$`, value)
	[base, digits] := split_base(lower(replace(trim_left(value, "+-"), "_", "")))
}

sign(value) := -1 if {
	startswith(value, "-")
} else := 1

split_base(s) := [16, substring(s, 2, -1)] if {
	startswith(s, "0x")
} else := [2, substring(s, 2, -1)] if {
	startswith(s, "0b")
} else := [8, substring(s, 2, -1)] if {
	startswith(s, "0o")
} else := [8, s] if {
	startswith(s, "0")
} else := [10, s]

# Each digit times base to the power of the number of digits after it.
digits_value(base, digits) := sum([v |
	some i, d in chars
	v := indexof("0123456789abcdef", d) * product([base | some _ in array.slice(chars, i + 1, count(chars))])
]) if {
	chars := split(digits, "")
}

# Fix the value where it is written: the argument after the flag for the
# separate form, otherwise the flag itself. A bare flag followed by another
# option has no value, so the fix rewrites the flag and keeps the option.
value_fix(container, cmd, i) := {"path": flag_path(container, i + 1), "value": "10"} if {
	not contains(cmd[i], "=")
	i + 1 < count(cmd)
	not is_option(cmd[i + 1])
} else := {"path": flag_path(container, i), "value": "--audit-log-maxbackup=10"}

# An argument starting with - is another option, unless it is a negative
# number, which pflag reads as the value.
is_option(arg) if {
	startswith(arg, "-")
	not parse_int(arg)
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
