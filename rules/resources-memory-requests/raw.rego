# regal ignore:directory-package-mismatch 
package armo_builtins

import rego.v1

# Ephemeral containers are excluded because Kubernetes forbids their resources field.
# Requests can also be set for the whole pod in spec.resources.
#  ================================== no memory requests ==================================
# Fails if pod does not have container with memory requests
deny contains msga if {
	pod := input[_]
	pod.kind == "Pod"
	some container_type in {"containers", "initContainers"}
	container := pod.spec[container_type][i]
	not container.resources.requests.memory
	not pod_level_request(pod.spec)
	fixPaths := [{"path": sprintf("spec.%v[%v].resources.requests.memory", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Container: %v does not have memory-limit or request", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPaths,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# Fails if workload does not have container with memory requests
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	some container_type in {"containers", "initContainers"}
	container := wl.spec.template.spec[container_type][i]
	not container.resources.requests.memory
	not pod_level_request(wl.spec.template.spec)
	fixPaths := [{"path": sprintf("spec.template.spec.%v[%v].resources.requests.memory", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v   does not have memory-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPaths,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Fails if cronjob does not have container with memory requests
deny contains msga if {
	wl := input[_]
	wl.kind == "CronJob"
	some container_type in {"containers", "initContainers"}
	container = wl.spec.jobTemplate.spec.template.spec[container_type][i]
	not container.resources.requests.memory
	not pod_level_request(wl.spec.jobTemplate.spec.template.spec)
	fixPaths := [{"path": sprintf("spec.jobTemplate.spec.template.spec.%v[%v].resources.requests.memory", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v   does not have memory-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPaths,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# The memory request set for the whole pod. If only the pod limit is set, the API server uses it as the pod request,
# but only if no container sets a request or a limit for memory.
pod_level_request(pod_spec) := {"value": pod_spec.resources.requests.memory, "path": "resources.requests.memory"}

pod_level_request(pod_spec) := {"value": pod_spec.resources.limits.memory, "path": "resources.limits.memory"} if {
	not pod_spec.resources.requests.memory
	not any_container_sets_memory(pod_spec)
}

any_container_sets_memory(pod_spec) if {
	some container_type in {"containers", "initContainers"}
	some container in pod_spec[container_type]
	some field in {"requests", "limits"}
	container.resources[field].memory
}
