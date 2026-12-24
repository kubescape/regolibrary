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
		has_sudo_command(val)
	]
	count(path) > 0
}

has_sudo_command(cmd) if {
	is_string(cmd)
	sudo_word_patterns := [
		# sudo followed by a separator, or at the end of the text
		`(?:^|[\s;|&(/\x60'"])sudo(?:$|[\s;|&)<>\x60])`,
		# "sudo" as a whole quoted word. Quoted text next to other text is part of
		# the same word in a shell: "sudo'foo'" runs sudofoo. An attached option
		# (-c"sudo"), a Python string prefix (r"sudo") or a Perl quote operator (q"sudo")
		# may precede the quote. A method call ("sudo".strip()) or a Perl or PHP string
		# concatenation ("sudo"." id", "sudo".q" id", "sudo".(" id")) may follow it.
		`(?:^|[\s;|&(/\x60]|(?:^|[^\w.'"-])(?:-\w+|[bBfFrRuU]{1,2}|q[qx]?)?['"]+)sudo['"]+(?:$|[^\w./'"-]|\.\s*(?:\w*\s*\(|q[qx]?['"{\[/]|['"$]))`,
	]
	some pattern in sudo_word_patterns
	regex.match(pattern, cmd)
}
