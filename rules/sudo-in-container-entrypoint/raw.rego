# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

deny contains msga if {
	start_of_path := "spec."
	paths_to_containers := {["spec", "containers"], ["spec", "initContainers"], ["spec", "ephemeralContainers"]}
	path_to_containers := paths_to_containers[_]
	pod := input[_]
	pod.kind == "Pod"
	containers := object.get(pod, path_to_containers, [])
	container := containers[i]
	result := is_sudo_entrypoint(container, start_of_path, path_to_containers[count(path_to_containers) - 1], i)
	msga := {
		"alertMessage": sprintf("container: %v in pod: %v  have sudo in entrypoint", [container.name, pod.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": [],
		"reviewPaths": result,
		"failedPaths": result,
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	start_of_path := "spec.template.spec."
	paths_to_containers := {["spec", "template", "spec", "containers"], ["spec", "template", "spec", "initContainers"]}
	path_to_containers := paths_to_containers[_]
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	containers := object.get(wl, path_to_containers, [])
	container := containers[i]
	result := is_sudo_entrypoint(container, start_of_path, path_to_containers[count(path_to_containers) - 1], i)
	msga := {
		"alertMessage": sprintf("container: %v in %v: %v  have sudo in entrypoint", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": [],
		"reviewPaths": result,
		"failedPaths": result,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

deny contains msga if {
	start_of_path := "spec.jobTemplate.spec.template.spec."
	paths_to_containers := {["spec", "jobTemplate", "spec", "template", "spec", "containers"], ["spec", "jobTemplate", "spec", "template", "spec", "initContainers"]}
	path_to_containers := paths_to_containers[_]
	wl := input[_]
	wl.kind == "CronJob"
	containers := object.get(wl, path_to_containers, [])
	container := containers[i]
	result := is_sudo_entrypoint(container, start_of_path, path_to_containers[count(path_to_containers) - 1], i)
	msga := {
		"alertMessage": sprintf("container: %v in cronjob: %v  have sudo in entrypoint", [container.name, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": [],
		"reviewPaths": result,
		"failedPaths": result,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

is_sudo_entrypoint(container, start_of_path, container_type, i) := path if {
	fields := ["command", "args"]
	path := [sprintf("%v%v[%v].%v[%v]", [start_of_path, container_type, format_int(i, 10), field, format_int(k, 10)]) |
		field := fields[_]
		val := object.get(container, field, [])[k]
		has_sudo_command(without_longer_command_name(container, field, k, val))
	]
	count(path) > 0
}

has_sudo_command(cmd) if {
	is_string(cmd)
	regex.match(`(?:^|[\s;|&(/\x60'"])sudo(?:$|[\s;|&)<>\x60'"])`, cmd)
}

# In a shell, quoted text next to other text is one word: sudo'foo' runs sudofoo. This is certain
# only for the command name of a script that is one simple command. In any other place, such as
# the source of another interpreter, the same text can run sudo, so the text stays as it is.
without_longer_command_name(container, field, k, cmd) := regex.replace(cmd, simple_command, "$1") if {
	is_shell_script(container, field, k)
	longer_name := `(?:sudo(?:'[\w.-]+'|"[\w.-]+")|[\w.-]+(?:'sudo'|"sudo")|(?:'sudo'|"sudo")[\w.-]+)`
	simple_command := sprintf(`^\s*%v((?:\s[\w\s./:=,'"-]*)?)$`, [longer_name])
} else := cmd

# the text after -c in an entrypoint such as ["/bin/sh", "-c", "text"]
is_shell_script(container, field, k) if {
	regex.match(`^(?:(?:/usr)?/bin/)?(?:ba|da|a|k|z)?sh$`, container.command[0])
	entrypoint := array.concat(container.command, object.get(container, "args", []))
	entrypoint[1] == "-c"
	{"command": 0, "args": count(container.command)}[field] + k == 2
}
