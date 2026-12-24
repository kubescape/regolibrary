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
	shell_only := is_shell_only(container)
	path := [sprintf("%v%v[%v].%v[%v]", [start_of_path, container_type, format_int(i, 10), field, format_int(k, 10)]) |
		field := fields[_]
		val := object.get(container, field, [])[k]
		has_sudo_command(val, shell_only)
	]
	count(path) > 0
}

has_sudo_command(cmd, shell_only) if {
	is_string(cmd)
	text := without_longer_shell_words(cmd, shell_only)
	regex.match(`(?:^|[\s;|&(/\x60'"])sudo(?:$|[\s;|&)<>\x60'"])`, text)
}

# In a shell, quoted text next to other text is one word: sudo'foo' runs sudofoo and
# foo"sudo" runs foosudo. In Perl, Ruby or Python, similar text can run sudo, so this is
# used only for an entrypoint that starts a shell and names no other interpreter.
without_longer_shell_words(cmd, false) := cmd

without_longer_shell_words(cmd, true) := regex.replace(cmd, sprintf(`%v(?:%v|%v)`, [word_start, text_before, text_after]), "$1") if {
	word_start := `(^|[\s;|&(\x60])`
	# foo"sudo", but not the option -c"sudo" or the path /usr/bin/"sudo"
	text_before := `\w(?:[\w./-]*[\w.-])?['"]+sudo['"]+[\w./-]*`
	# sudo'foo', "sudo"foo and 'sudo'.sh
	text_after := `['"]*sudo['"]+[\w./-]+`
}

default is_shell_only(_) := false

is_shell_only(container) if {
	entrypoint := array.concat(object.get(container, "command", []), object.get(container, "args", []))
	regex.match(`^(?:/\S*/)?(?:ba|da|a|k|z)?sh$`, entrypoint[0])
	every text in entrypoint {
		not regex.match(`(?i)perl|ruby|python|php|node|deno|bun|awk|lua|tcl|expect|groovy|rscript|julia|pwsh`, text)
	}
}
