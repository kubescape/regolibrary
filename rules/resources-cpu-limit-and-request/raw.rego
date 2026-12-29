# regal ignore:directory-package-mismatch,file-length
package armo_builtins

import rego.v1

# Ephemeral containers are excluded because Kubernetes forbids their resources field.
# Limits and requests can also be set for the whole pod in spec.resources.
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

# ==================================== no CPU limits =============================================
# Fails if pod does not have container with CPU-limits
deny contains msga if {
	pod := input[_]
	pod.kind == "Pod"
	some container_type in {"containers", "initContainers"}
	container := pod.spec[container_type][i]
	not container.resources.limits.cpu
	not pod.spec.resources.limits.cpu

	fixPaths := [{"path": sprintf("spec.%v[%v].resources.limits.cpu", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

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

# Fails if workload does not have container with CPU-limits
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	some container_type in {"containers", "initContainers"}
	container := wl.spec.template.spec[container_type][i]
	not container.resources.limits.cpu
	not wl.spec.template.spec.resources.limits.cpu

	fixPaths := [{"path": sprintf("spec.template.spec.%v[%v].resources.limits.cpu", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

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

# Fails if cronjob does not have container with CPU-limits
deny contains msga if {
	wl := input[_]
	wl.kind == "CronJob"
	some container_type in {"containers", "initContainers"}
	container = wl.spec.jobTemplate.spec.template.spec[container_type][i]
	not container.resources.limits.cpu
	not wl.spec.jobTemplate.spec.template.spec.resources.limits.cpu

	fixPaths := [{"path": sprintf("spec.jobTemplate.spec.template.spec.%v[%v].resources.limits.cpu", [container_type, format_int(i, 10)]), "value": "YOUR_VALUE"}]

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

# ============================================= cpu limits exceed min/max =============================================

# Fails if pod exceeds CPU-limit or request
deny contains msga if {
	path := "resources.limits.cpu"
	pod := input[_]
	pod.kind == "Pod"
	some container_type in {"containers", "initContainers"}
	container := pod.spec[container_type][i]
	cpu_limit := container.resources.limits.cpu
	is_limit_exceeded_cpu(cpu_limit)

	failed_paths := sprintf("spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v exceeds CPU-limit or request", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# Fails if workload exceeds CPU-limit or request
deny contains msga if {
	path := "resources.limits.cpu"
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	some container_type in {"containers", "initContainers"}
	container := wl.spec.template.spec[container_type][i]

	cpu_limit := container.resources.limits.cpu
	is_limit_exceeded_cpu(cpu_limit)

	failed_paths := sprintf("spec.template.spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v exceeds CPU-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Fails if cronjob doas exceeds CPU-limit or request
deny contains msga if {
	path := "resources.limits.cpu"
	wl := input[_]
	wl.kind == "CronJob"
	some container_type in {"containers", "initContainers"}
	container = wl.spec.jobTemplate.spec.template.spec[container_type][i]

	cpu_limit := container.resources.limits.cpu
	is_limit_exceeded_cpu(cpu_limit)

	failed_paths := sprintf("spec.jobTemplate.spec.template.spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v exceeds CPU-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# ============================================= cpu requests exceed min/max =============================================

# Fails if pod exceeds CPU-limit or request
deny contains msga if {
	path := "resources.requests.cpu"
	pod := input[_]
	pod.kind == "Pod"
	some container_type in {"containers", "initContainers"}
	container := pod.spec[container_type][i]
	cpu_req := container.resources.requests.cpu
	is_req_exceeded_cpu(cpu_req)

	failed_paths := sprintf("spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v exceeds CPU-limit or request", [container.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# Fails if workload exceeds CPU-limit or request
deny contains msga if {
	path := "resources.requests.cpu"
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	some container_type in {"containers", "initContainers"}
	container := wl.spec.template.spec[container_type][i]

	cpu_req := container.resources.requests.cpu
	is_req_exceeded_cpu(cpu_req)

	failed_paths := sprintf("spec.template.spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v exceeds CPU-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Fails if cronjob doas exceeds CPU-limit or request
deny contains msga if {
	path := "resources.requests.cpu"
	wl := input[_]
	wl.kind == "CronJob"
	some container_type in {"containers", "initContainers"}
	container = wl.spec.jobTemplate.spec.template.spec[container_type][i]

	cpu_req := container.resources.requests.cpu
	is_req_exceeded_cpu(cpu_req)

	failed_paths := sprintf("spec.jobTemplate.spec.template.spec.%v[%v].%v", [container_type, format_int(i, 10), path])

	msga := {
		"alertMessage": sprintf("Container: %v in %v: %v exceeds CPU-limit or request", [container.name, wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [failed_paths],
		"failedPaths": [failed_paths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# ============================================= pod-level values outside min/max =============================================

# Fails if the pod-level CPU limit is outside min/max and a container has no limit of its own
deny contains msga if {
	wl := input[_]
	[path, pod_spec] := pod_spec_of(wl)
	has_container_without(pod_spec, "limits")
	is_limit_exceeded_cpu(pod_spec.resources.limits.cpu)

	msga := pod_level_message(wl, "limit", sprintf("%v.resources.limits.cpu", [path]))
}

# Fails if the pod-level CPU request is outside min/max and a container has no request of its own
deny contains msga if {
	wl := input[_]
	[path, pod_spec] := pod_spec_of(wl)
	has_container_without(pod_spec, "requests")
	request := pod_level_request(pod_spec)
	is_req_exceeded_cpu(request.value)

	msga := pod_level_message(wl, "request", sprintf("%v.%v", [path, request.path]))
}

pod_level_message(wl, field, path) := {
	"alertMessage": sprintf("%v: %v has a pod-level CPU %v outside the configured range", [wl.kind, workload_name(wl), field]),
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
	not container.resources[field].cpu
}

#################################################################################################################

is_min_max_exceeded_cpu(container) := "resources.limits.cpu" if {
	cpu_limit := container.resources.limits.cpu
	is_limit_exceeded_cpu(cpu_limit)
} else := "resources.requests.cpu" if {
	cpu_req := container.resources.requests.cpu
	is_req_exceeded_cpu(cpu_req)
} else := ""

is_limit_exceeded_cpu(cpu_limit) if {
	is_min_limit_exceeded_cpu(cpu_limit)
}

is_limit_exceeded_cpu(cpu_limit) if {
	is_max_limit_exceeded_cpu(cpu_limit)
}

is_req_exceeded_cpu(cpu_req) if {
	is_max_request_exceeded_cpu(cpu_req)
}

is_req_exceeded_cpu(cpu_req) if {
	is_min_request_exceeded_cpu(cpu_req)
}

is_max_limit_exceeded_cpu(cpu_limit) if {
	cpu_limit_max := data.postureControlInputs.cpu_limit_max[_]
	compare_max(cpu_limit_max, cpu_limit)
}

is_min_limit_exceeded_cpu(cpu_limit) if {
	cpu_limit_min := data.postureControlInputs.cpu_limit_min[_]
	compare_min(cpu_limit_min, cpu_limit)
}

is_max_request_exceeded_cpu(cpu_req) if {
	cpu_req_max := data.postureControlInputs.cpu_request_max[_]
	compare_max(cpu_req_max, cpu_req)
}

is_min_request_exceeded_cpu(cpu_req) if {
	cpu_req_min := data.postureControlInputs.cpu_request_min[_]
	compare_min(cpu_req_min, cpu_req)
}

##############
# helpers

# Compare two Kubernetes CPU quantities by normalizing both sides to millicores.
# Supports the milli suffix ("m") and unitless whole/fractional cores.
compare_max(limit, given) if {
	cpu_to_millicores(given) > cpu_to_millicores(limit)
}
compare_min(threshold, given) if {
	cpu_to_millicores(given) < cpu_to_millicores(threshold)
}

# Parse a Kubernetes CPU quantity string into millicores.
# Accepts every decimal suffix Kubernetes accepts: n, u, m, none, k, M, G, T, P, E.
# "500m" -> 500, "1" -> 1000, "0.5" -> 500, "2k" -> 2000000.
# Scaling moves the decimal point instead of multiplying or dividing, so a value
# such as "0.004k" converts to exactly 4000 millicores. OPA's multiplication can
# drift (0.004 * 1000000 == 3999.9999999999999998), which would break equality
# with a threshold of "4".
cpu_to_millicores(q) := n if {
	s := sprintf("%v", [q])
	endswith(s, "n")
	n := cpu_scale_decimal(trim_suffix(s, "n"), -6)
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "u")
	n := cpu_scale_decimal(trim_suffix(s, "u"), -3)
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "m")
	n := cpu_scale_decimal(trim_suffix(s, "m"), 0)
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "k")
	n := cpu_scale_decimal(trim_suffix(s, "k"), 6)
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "M")
	n := cpu_scale_decimal(trim_suffix(s, "M"), 9)
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "G")
	n := cpu_scale_decimal(trim_suffix(s, "G"), 12)
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "T")
	n := cpu_scale_decimal(trim_suffix(s, "T"), 15)
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "P")
	n := cpu_scale_decimal(trim_suffix(s, "P"), 18)
} else := n if {
	s := sprintf("%v", [q])
	endswith(s, "E")
	n := cpu_scale_decimal(trim_suffix(s, "E"), 21)
} else := n if {
	n := cpu_scale_decimal(sprintf("%v", [q]), 3)
}

# cpu_scale_decimal(raw, shift) returns raw * 10^shift, computed on the decimal
# digits so the result is exact. raw may be a plain decimal or use an exponent
# ("1e-07"), which is how small YAML numbers are rendered.
cpu_scale_decimal(raw, shift) := n if {
	parts := regex.split(`[eE]`, raw)
	count(parts) <= 2
	signed := cpu_split_sign(parts[0])
	regex.match(`^[0-9]*\.?[0-9]*$`, signed[1])
	regex.match(`[0-9]`, signed[1])
	exp := cpu_decimal_exponent(parts)
	dp := split(signed[1], ".")
	frac := cpu_fraction_digits(dp)
	digits := cpu_strip_leading_zeros(concat("", [dp[0], frac]))
	scale := (shift + exp) - count(frac)
	n := to_number(concat("", [signed[0], cpu_place_decimal(digits, scale)]))
}

cpu_decimal_exponent(parts) := 0 if {
	count(parts) == 1
}

cpu_decimal_exponent(parts) := e if {
	count(parts) == 2
	e := cpu_parse_signed_int(parts[1])
}

cpu_parse_signed_int(s) := n if {
	signed := cpu_split_sign(s)
	regex.match(`^[0-9]+$`, signed[1])
	n := to_number(concat("", [signed[0], cpu_strip_leading_zeros(signed[1])]))
}

cpu_split_sign(s) := ["-", trim_prefix(s, "-")] if {
	startswith(s, "-")
}

cpu_split_sign(s) := ["", trim_prefix(s, "+")] if {
	startswith(s, "+")
}

cpu_split_sign(s) := ["", s] if {
	not startswith(s, "-")
	not startswith(s, "+")
}

cpu_fraction_digits(dp) := "" if {
	count(dp) == 1
}

cpu_fraction_digits(dp) := dp[1] if {
	count(dp) == 2
}

cpu_strip_leading_zeros(s) := t if {
	t := trim_left(s, "0")
	t != ""
}

cpu_strip_leading_zeros(s) := "0" if {
	trim_left(s, "0") == ""
}

cpu_zeros(k) := "" if {
	k <= 0
}

cpu_zeros(k) := concat("", ["0" | some i in numbers.range(1, k)]) if {
	k > 0
}

# Render digits * 10^scale as a decimal string that to_number accepts.
cpu_place_decimal("0", _) := "0"

cpu_place_decimal(digits, scale) := concat("", [digits, cpu_zeros(scale)]) if {
	digits != "0"
	scale >= 0
}

cpu_place_decimal(digits, scale) := concat("", [substring(digits, 0, count(digits) + scale), ".", substring(digits, count(digits) + scale, -1)]) if {
	digits != "0"
	scale < 0
	count(digits) + scale > 0
}

cpu_place_decimal(digits, scale) := concat("", ["0.", cpu_zeros((0 - scale) - count(digits)), digits]) if {
	digits != "0"
	scale < 0
	count(digits) + scale <= 0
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
