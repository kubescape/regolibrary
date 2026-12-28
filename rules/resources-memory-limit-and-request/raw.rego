# regal ignore:directory-package-mismatch 
package armo_builtins

import rego.v1

# Ephemeral containers are excluded because Kubernetes forbids their resources field.
# Limits and requests can also be set for the whole pod in spec.resources.
#  ================================== no memory limits ==================================
# Fails if pod does not have container with memory-limits
deny contains msga if {
	pod := input[_]
	pod.kind == "Pod"
	some container_type in {"containers", "initContainers"}
	container := pod.spec[container_type][i]
	not container.resources.limits.memory
	not pod.spec.resources.limits.memory
	fixPaths := [{"path": sprintf("spec.%v[%v].resources.limits.memory", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Container: %v does not have memory-limit or request", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPaths,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# Fails if workload does not have container with memory-limits
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	some container_type in {"containers", "initContainers"}
	container := wl.spec.template.spec[container_type][i]
	not container.resources.limits.memory
	not wl.spec.template.spec.resources.limits.memory
	fixPaths := [{"path": sprintf("spec.template.spec.%v[%v].resources.limits.memory", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v   does not have memory-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPaths,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Fails if cronjob does not have container with memory-limits
deny contains msga if {
	wl := input[_]
	wl.kind == "CronJob"
	some container_type in {"containers", "initContainers"}
	container = wl.spec.jobTemplate.spec.template.spec[container_type][i]
	not container.resources.limits.memory
	not wl.spec.jobTemplate.spec.template.spec.resources.limits.memory
	fixPaths := [{"path": sprintf("spec.jobTemplate.spec.template.spec.%v[%v].resources.limits.memory", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v   does not have memory-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPaths,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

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

# ============================================= memory requests exceed min/max =============================================

# Fails if pod exceeds memory request
deny contains msga if {
	path := "resources.requests.memory"
	pod := input[_]
	pod.kind == "Pod"
	some container_type in {"containers", "initContainers"}
	container := pod.spec[container_type][i]
	memory_req := container.resources.requests.memory
	is_req_exceeded_memory(memory_req)

	failed_paths := sprintf("spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v exceeds memory request", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# Fails if workload exceeds memory request
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	path := "resources.requests.memory"
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	some container_type in {"containers", "initContainers"}
	container := wl.spec.template.spec[container_type][i]

	memory_req := container.resources.requests.memory
	is_req_exceeded_memory(memory_req)

	failed_paths := sprintf("spec.template.spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v exceeds memory request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Fails if cronjob exceeds memory request
deny contains msga if {
	path := "resources.requests.memory"
	wl := input[_]
	wl.kind == "CronJob"
	some container_type in {"containers", "initContainers"}
	container = wl.spec.jobTemplate.spec.template.spec[container_type][i]

	memory_req := container.resources.requests.memory
	is_req_exceeded_memory(memory_req)

	failed_paths := sprintf("spec.jobTemplate.spec.template.spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v exceeds memory request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# ============================================= memory limits exceed min/max =============================================

# Fails if pod exceeds memory-limit
deny contains msga if {
	path := "resources.limits.memory"
	pod := input[_]
	pod.kind == "Pod"
	some container_type in {"containers", "initContainers"}
	container := pod.spec[container_type][i]
	memory_limit := container.resources.limits.memory
	is_limit_exceeded_memory(memory_limit)

	failed_paths := sprintf("spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v exceeds memory-limit ", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# Fails if workload exceeds memory-limit
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	path := "resources.limits.memory"
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	some container_type in {"containers", "initContainers"}
	container := wl.spec.template.spec[container_type][i]

	memory_limit := container.resources.limits.memory
	is_limit_exceeded_memory(memory_limit)

	failed_paths := sprintf("spec.template.spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v exceeds memory-limit", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Fails if cronjob exceeds memory-limit
deny contains msga if {
	path := "resources.limits.memory"
	wl := input[_]
	wl.kind == "CronJob"
	some container_type in {"containers", "initContainers"}
	container = wl.spec.jobTemplate.spec.template.spec[container_type][i]

	memory_limit := container.resources.limits.memory
	is_limit_exceeded_memory(memory_limit)

	failed_paths := sprintf("spec.jobTemplate.spec.template.spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v exceeds memory-limit", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# ============================================= pod-level values outside min/max =============================================

# Fails if the pod-level memory limit is outside min/max and a container has no limit of its own
deny contains msga if {
	wl := input[_]
	[path, pod_spec] := pod_spec_of(wl)
	has_container_without(pod_spec, "limits")
	is_limit_exceeded_memory(pod_spec.resources.limits.memory)

	msga := pod_level_message(wl, "limit", sprintf("%v.resources.limits.memory", [path]))
}

# Fails if the pod-level memory request is outside min/max and a container has no request of its own
deny contains msga if {
	wl := input[_]
	[path, pod_spec] := pod_spec_of(wl)
	has_container_without(pod_spec, "requests")
	request := pod_level_request(pod_spec)
	is_req_exceeded_memory(request.value)

	msga := pod_level_message(wl, "request", sprintf("%v.%v", [path, request.path]))
}

pod_level_message(wl, field, path) := {
	"alertMessage": sprintf("%v: %v has a pod-level memory %v outside the configured range", [wl.kind, workload_name(wl), field]),
	"packagename": "armo_builtins",
	"alertScore": 7,
	"reviewPaths": [path],
	"failedPaths": [path],
	"fixPaths": [],
	"alertObject": {"k8sApiObjects": [wl]},
}

# objects created with metadata.generateName have no name yet
workload_name(wl) := wl.metadata.name if {
	wl.metadata.name != ""
} else := object.get(wl, ["metadata", "generateName"], "")

pod_spec_of(wl) := ["spec", wl.spec] if {
	wl.kind == "Pod"
}

pod_spec_of(wl) := ["spec.template.spec", wl.spec.template.spec] if {
	wl.kind in {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
}

pod_spec_of(wl) := ["spec.jobTemplate.spec.template.spec", wl.spec.jobTemplate.spec.template.spec] if {
	wl.kind == "CronJob"
}

has_container_without(pod_spec, field) if {
	some container_type in {"containers", "initContainers"}
	some container in pod_spec[container_type]
	not container.resources[field].memory
}

######################################################################################################

is_limit_exceeded_memory(memory_limit) if {
	is_min_limit_exceeded_memory(memory_limit)
}

is_limit_exceeded_memory(memory_limit) if {
	is_max_limit_exceeded_memory(memory_limit)
}

is_req_exceeded_memory(memory_req) if {
	is_max_request_exceeded_memory(memory_req)
}

is_req_exceeded_memory(memory_req) if {
	is_min_request_exceeded_memory(memory_req)
}

# helpers

is_max_limit_exceeded_memory(memory_limit) if {
	memory_limit_max := data.postureControlInputs.memory_limit_max[_]
	compare_max(memory_limit_max, memory_limit)
}

is_min_limit_exceeded_memory(memory_limit) if {
	memory_limit_min := data.postureControlInputs.memory_limit_min[_]
	compare_min(memory_limit_min, memory_limit)
}

is_max_request_exceeded_memory(memory_req) if {
	memory_req_max := data.postureControlInputs.memory_request_max[_]
	compare_max(memory_req_max, memory_req)
}

is_min_request_exceeded_memory(memory_req) if {
	memory_req_min := data.postureControlInputs.memory_request_min[_]
	compare_min(memory_req_min, memory_req)
}

##############
# helpers

# Compare two Kubernetes memory quantities by normalizing both sides to bytes.
# Supports binary (Ki/Mi/Gi/Ti/Pi/Ei), decimal (k/K/M/G/T/P/E) and unitless byte counts.
compare_max(limit, given) if {
	mem_to_bytes(given) > mem_to_bytes(limit)
}

compare_min(threshold, given) if {
	mem_to_bytes(given) < mem_to_bytes(threshold)
}

# Parse a Kubernetes memory quantity string into bytes.
# Order matters: binary two-char suffixes are checked before single-char decimal
# suffixes so "Mi" is not misread as "M".
mem_to_bytes(q) := n if {
	s := sprintf("%v", [q])
	endswith(s, "Ki")
	n := to_number(trim_suffix(s, "Ki")) * 1024
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "Mi")
	n := to_number(trim_suffix(s, "Mi")) * 1048576
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "Gi")
	n := to_number(trim_suffix(s, "Gi")) * 1073741824
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "Ti")
	n := to_number(trim_suffix(s, "Ti")) * 1099511627776
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "Pi")
	n := to_number(trim_suffix(s, "Pi")) * 1125899906842624
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "Ei")
	n := to_number(trim_suffix(s, "Ei")) * 1152921504606846976
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "m")
	n := to_number(trim_suffix(s, "m")) / 1000
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "k")
	n := to_number(trim_suffix(s, "k")) * 1000
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "K")
	n := to_number(trim_suffix(s, "K")) * 1000
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "M")
	n := to_number(trim_suffix(s, "M")) * 1000000
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "G")
	n := to_number(trim_suffix(s, "G")) * 1000000000
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "T")
	n := to_number(trim_suffix(s, "T")) * 1000000000000
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "P")
	n := to_number(trim_suffix(s, "P")) * 1000000000000000
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "E")
	n := to_number(trim_suffix(s, "E")) * 1000000000000000000
} else := n if {
	n := to_number(q)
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
