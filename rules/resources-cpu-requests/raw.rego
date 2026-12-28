# regal ignore:directory-package-mismatch 
package armo_builtins

import rego.v1

# Ephemeral containers are excluded because Kubernetes forbids their resources field.
# Requests can also be set for the whole pod in spec.resources.
# ==================================== no CPU requests =============================================
# Fails if pod does not have container with CPU request
deny contains msga if {
	pod := input[_]
	pod.kind == "Pod"
	some container_type in {"containers", "initContainers"}
	container := pod.spec[container_type][i]
	not container.resources.requests.cpu
	not pod_level_request(pod.spec)

	fixPaths := [{"path": sprintf("spec.%v[%v].resources.requests.cpu", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Container: %v does not have CPU-limit or request", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": fixPaths,
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# Fails if workload does not have container with CPU requests
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	some container_type in {"containers", "initContainers"}
	container := wl.spec.template.spec[container_type][i]
	not container.resources.requests.cpu
	not pod_level_request(wl.spec.template.spec)

	fixPaths := [{"path": sprintf("spec.template.spec.%v[%v].resources.requests.cpu", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v   does not have CPU-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": fixPaths,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Fails if cronjob does not have container with CPU requests
deny contains msga if {
	wl := input[_]
	wl.kind == "CronJob"
	some container_type in {"containers", "initContainers"}
	container = wl.spec.jobTemplate.spec.template.spec[container_type][i]
	not container.resources.requests.cpu
	not pod_level_request(wl.spec.jobTemplate.spec.template.spec)

	fixPaths := [{"path": sprintf("spec.jobTemplate.spec.template.spec.%v[%v].resources.requests.cpu", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v   does not have CPU-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": fixPaths,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# The CPU request set for the whole pod. If only the pod limit is set, the API server uses it as the pod request,
# but only if no container sets a request or a limit for CPU.
pod_level_request(pod_spec) := {"value": pod_spec.resources.requests.cpu, "path": "resources.requests.cpu"}

pod_level_request(pod_spec) := {"value": pod_spec.resources.limits.cpu, "path": "resources.limits.cpu"} if {
	not pod_spec.resources.requests.cpu
	not any_container_sets_cpu(pod_spec)
}

any_container_sets_cpu(pod_spec) if {
	some container_type in {"containers", "initContainers"}
	some container in pod_spec[container_type]
	some field in {"requests", "limits"}
	container.resources[field].cpu
}
