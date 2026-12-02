# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

import data.cautils

# Fails if pod has insecure-port flag enabled
deny contains msga if {
	pod := input[_]
	pod.kind == "Pod"
	contains(pod.metadata.name, "kube-apiserver")
	container := pod.spec.containers[i]
	path = is_insecure_port_flag(container, i)
	msga := {
		"alertMessage": sprintf("The API server container: %v has insecure-port flag enabled", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [path],
		"failedPaths": [path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# The insecure port is enabled when the last --insecure-port on the command
# line, the one pflag keeps, has a value other than 0. Any port counts, not
# only ones starting with 1 (8080 was the historical default).
is_insecure_port_flag(container, i) := path if {
	j := last_flag_index(container.command)
	not port_disabled(flag_value(container.command, j))
	path := sprintf("spec.containers[%v].command[%v]", [format_int(i, 10), format_int(j, 10)])
}

last_flag_index(args) := max({j |
	some j, arg in args
	split(arg, "=")[0] == "--insecure-port"
})

# The flag's value, given as --insecure-port=<port> or --insecure-port <port>.
flag_value(args, j) := value if {
	contains(args[j], "=")
	value := substring(args[j], count("--insecure-port="), -1)
} else := args[j + 1]

port_disabled(value) if to_number(value) == 0
