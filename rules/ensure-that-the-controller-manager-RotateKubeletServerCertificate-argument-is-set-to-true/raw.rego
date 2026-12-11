# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msg if {
	some obj in input
	is_controller_manager(obj)
	result = invalid_flag(obj.spec.containers[0])
	msg := {
		"alertMessage": "`RotateKubeletServerCertificate` is set to false on the controller manager",
		"alertScore": 2,
		"reviewPaths": result.failed_paths,
		"failedPaths": result.failed_paths,
		"fixPaths": result.fix_paths,
		"packagename": "armo_builtins",
		"alertObject": {"k8sApiObjects": [obj]},
	}
}

is_controller_manager(obj) if {
	obj.apiVersion == "v1"
	obj.kind == "Pod"
	obj.metadata.namespace == "kube-system"
	count(obj.spec.containers) == 1
	count(obj.spec.containers[0].command) > 0
	endswith(obj.spec.containers[0].command[0], "kube-controller-manager")
}

# The controller manager parses each gate value with strconv.ParseBool, and a
# later assignment of the same gate overrides an earlier one, within one
# --feature-gates and across repeated flags. Report the last assignment when it
# is false.
invalid_flag(container) := result if {
	cmd := get_flags(container)
	assignments := gate_assignments(cmd)
	[k, j, _, value] := assignments[count(assignments) - 1]
	value in {"0", "f", "F", "false", "FALSE", "False"}
	fixed := fixed_gates_arg(cmd[k], j)
	path := flag_path(container, k)
	result = {
		"failed_paths": [path],
		"fix_paths": [{"path": path, "value": fixed}],
	}
}

# The assignments of RotateKubeletServerCertificate in --feature-gates, in
# command-line order: [index of the argument holding the gate list, position in
# the list, the assignment as written, its value]. Handles both
# "--feature-gates=A=true,B=false" and "--feature-gates", "A=true,B=false".
# The controller manager normalizes "_" to "-" in flag names (cli.Run sets
# WordSepNormalizeFunc), so --feature_gates is the same flag.
gate_assignments(cmd) := sort([[k, j, gate, trim_space(substring(gate, indexof(gate, "=") + 1, -1))] |
	some i, arg in cmd
	[k, gates] := feature_gates_arg(cmd, i, arg)
	some j, gate in split(gates, ",")
	contains(gate, "=")
	trim_space(substring(gate, 0, indexof(gate, "="))) == "RotateKubeletServerCertificate"
])

feature_gates_arg(_, i, arg) := [i, trim_prefix(arg, prefix)] if {
	some prefix in {"--feature-gates=", "--feature_gates="}
	startswith(arg, prefix)
}

feature_gates_arg(cmd, i, arg) := [i + 1, cmd[i + 1]] if {
	arg in {"--feature-gates", "--feature_gates"}
}

# The argument holding the gate list, with only entry j of the list set to
# RotateKubeletServerCertificate=true. Other entries, including earlier
# assignments of the same gate, are kept as written.
fixed_gates_arg(arg, j) := concat("", [prefix, concat(",", entries)]) if {
	prefix := gates_prefix(arg)
	entries := [entry |
		some n, gate in split(trim_prefix(arg, prefix), ",")
		entry := fixed_entry(n, j, gate)
	]
}

# The flag prefix of an "=" form argument, as written, so the fix keeps the
# spelling. The value argument of the separate form has none.
gates_prefix(arg) := prefix if {
	some prefix in {"--feature-gates=", "--feature_gates="}
	startswith(arg, prefix)
} else := ""

fixed_entry(n, j, _) := "RotateKubeletServerCertificate=true" if n == j

fixed_entry(n, j, gate) := gate if n != j

# Combine command and args so flags are detected regardless of where the
# distribution places them. kubeadm puts flags in command; RKE2/k3s keep
# command as ["kube-controller-manager"] and pass all flags via args.
get_flags(container) := array.concat(container.command, [arg | arg := container.args[_]])

# Map an index into the combined command+args list back to the real path, so
# findings on RKE2/k3s point at args[j] instead of a non-existent command[i].
flag_path(container, i) := sprintf("spec.containers[0].command[%d]", [i]) if {
	i < count(container.command)
} else := sprintf("spec.containers[0].args[%d]", [i - count(container.command)])
