# regal ignore:directory-package-mismatch 
package armo_builtins

import rego.v1

# Ephemeral containers are excluded because Kubernetes forbids their resources field.

# Check if container has limits
deny contains msga if {
	start_of_path := "spec."
	pods := [pod | pod = input[_]; pod.kind == "Pod"]
	pod := pods[_]
	some container_type in {"containers", "initContainers"}
	container := pod.spec[container_type][i]

	fixPath := is_no_cpu_and_memory_limits_defined(pod.spec, container, start_of_path, container_type, i)

	msga := {
		"alertMessage": sprintf("there are no cpu and memory  limits defined for container : %v", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPath,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# Check if container has limits - for workloads
# If there is no limits specified in the workload, we check the namespace, since if limits are only specified for namespace
# and not in workload, it won't be on the yaml
deny contains msga if {
	start_of_path := "spec.template.spec."
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	some container_type in {"containers", "initContainers"}
	container := wl.spec.template.spec[container_type][i]

	fixPath := is_no_cpu_and_memory_limits_defined(wl.spec.template.spec, container, start_of_path, container_type, i)

	msga := {
		"alertMessage": sprintf("there are no cpu and memory limits defined for container : %v", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPath,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Check if container has limits - for cronjobs
# If there is no limits specified in the cronjob, we check the namespace, since if limits are only specified for namespace
# and not in cronjob, it won't be on the yaml
deny contains msga if {
	start_of_path := "spec.jobTemplate.spec.template.spec."
	wl := input[_]
	wl.kind == "CronJob"
	some container_type in {"containers", "initContainers"}
	container := wl.spec.jobTemplate.spec.template.spec[container_type][i]

	fixPath := is_no_cpu_and_memory_limits_defined(wl.spec.jobTemplate.spec.template.spec, container, start_of_path, container_type, i)

	msga := {
		"alertMessage": sprintf("there are no cpu and memory limits defined for container : %v", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPath,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Limits can also be set for the whole pod in spec.resources. They apply to all of its containers.
is_no_cpu_and_memory_limits_defined(pod_spec, container, start_of_path, container_type, i) := fixPath if {
	fixPath := [{"path": sprintf("%v%v[%v].resources.limits.%v", [start_of_path, container_type, format_int(i, 10), resource]), "value": "YOUR_VALUE"} |
		some resource in ["cpu", "memory"]
		not container.resources.limits[resource]
		not pod_spec.resources.limits[resource]
	]
	count(fixPath) > 0
}
