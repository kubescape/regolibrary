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
	flags := get_flags(container)
	j := last_flag_index(flags)
	not port_disabled(flag_value(flags, j))
	path := flag_path(container, i, j)
}

# Combine command and args so the flag is found in either: a Pod can keep
# command as ["kube-apiserver"] and pass the flags in args, which come after
# command. The comprehensions are null-safe.
get_flags(container) := array.concat(container_command(container), [arg | arg := container.args[_]])

# A container without command runs the image's entrypoint with its args, so an
# omitted command counts as an empty one.
container_command(container) := [arg | arg := container.command[_]]

# Map an index into the combined command+args list back to its real path.
flag_path(container, i, j) := sprintf("spec.containers[%d].command[%d]", [i, j]) if {
	j < count(container_command(container))
} else := sprintf("spec.containers[%d].args[%d]", [i, j - count(container_command(container))])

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
