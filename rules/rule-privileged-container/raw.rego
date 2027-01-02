# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

# Deny mutating action unless user is in group owning the resource

# privileged pods — containers
deny contains msga if {
	start_of_path := "spec."
	pod := input[_]
	pod.kind == "Pod"
	container := pod.spec.containers[i]
	path := isPrivilegedContainer(container, i, "containers", start_of_path)

	msga := {
		"alertMessage": sprintf("the following pods are defined as privileged: %v", [pod.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"fixPaths": [],
		"deletePaths": path,
		"failedPaths": path,
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# privileged pods — initContainers
deny contains msga if {
	start_of_path := "spec."
	pod := input[_]
	pod.kind == "Pod"
	container := pod.spec.initContainers[i]
	path := isPrivilegedContainer(container, i, "initContainers", start_of_path)

	msga := {
		"alertMessage": sprintf("the following pods are defined as privileged: %v", [pod.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"fixPaths": [],
		"deletePaths": path,
		"failedPaths": path,
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# privileged pods — ephemeralContainers
deny contains msga if {
	start_of_path := "spec."
	pod := input[_]
	pod.kind == "Pod"
	container := pod.spec.ephemeralContainers[i]
	path := isPrivilegedContainer(container, i, "ephemeralContainers", start_of_path)

	msga := {
		"alertMessage": sprintf("the following pods are defined as privileged: %v", [pod.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"fixPaths": [],
		"deletePaths": path,
		"failedPaths": path,
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# handles majority of workload resources — containers
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job", "ReplicationController"}
	start_of_path := "spec.template.spec."
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	container := wl.spec.template.spec.containers[i]
	path := isPrivilegedContainer(container, i, "containers", start_of_path)

	msga := {
		"alertMessage": sprintf("%v: %v is defined as privileged:", [wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"fixPaths": [],
		"deletePaths": path,
		"failedPaths": path,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# handles majority of workload resources — initContainers
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job", "ReplicationController"}
	start_of_path := "spec.template.spec."
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	container := wl.spec.template.spec.initContainers[i]
	path := isPrivilegedContainer(container, i, "initContainers", start_of_path)

	msga := {
		"alertMessage": sprintf("%v: %v is defined as privileged:", [wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"fixPaths": [],
		"deletePaths": path,
		"failedPaths": path,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# handles majority of workload resources — ephemeralContainers
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job", "ReplicationController"}
	start_of_path := "spec.template.spec."
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	container := wl.spec.template.spec.ephemeralContainers[i]
	path := isPrivilegedContainer(container, i, "ephemeralContainers", start_of_path)

	msga := {
		"alertMessage": sprintf("%v: %v is defined as privileged:", [wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"fixPaths": [],
		"deletePaths": path,
		"failedPaths": path,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# handles cronjob — containers
deny contains msga if {
	start_of_path := "spec.jobTemplate.spec.template.spec."
	wl := input[_]
	wl.kind == "CronJob"
	container := wl.spec.jobTemplate.spec.template.spec.containers[i]
	path := isPrivilegedContainer(container, i, "containers", start_of_path)

	msga := {
		"alertMessage": sprintf("the following cronjobs are defined as privileged: %v", [wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"fixPaths": [],
		"deletePaths": path,
		"failedPaths": path,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# handles cronjob — initContainers
deny contains msga if {
	start_of_path := "spec.jobTemplate.spec.template.spec."
	wl := input[_]
	wl.kind == "CronJob"
	container := wl.spec.jobTemplate.spec.template.spec.initContainers[i]
	path := isPrivilegedContainer(container, i, "initContainers", start_of_path)

	msga := {
		"alertMessage": sprintf("the following cronjobs are defined as privileged: %v", [wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"fixPaths": [],
		"deletePaths": path,
		"failedPaths": path,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# handles cronjob — ephemeralContainers
deny contains msga if {
	start_of_path := "spec.jobTemplate.spec.template.spec."
	wl := input[_]
	wl.kind == "CronJob"
	container := wl.spec.jobTemplate.spec.template.spec.ephemeralContainers[i]
	path := isPrivilegedContainer(container, i, "ephemeralContainers", start_of_path)

	msga := {
		"alertMessage": sprintf("the following cronjobs are defined as privileged: %v", [wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"fixPaths": [],
		"deletePaths": path,
		"failedPaths": path,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Only SYS_ADMIN capability
isPrivilegedContainer(container, i, array_name, start_of_path) := path if {
	not container.securityContext.privileged == true
	path = [sprintf("%v%v[%v].securityContext.capabilities.add[%v]", [start_of_path, array_name, format_int(i, 10), format_int(k, 10)]) | capabilite = container.securityContext.capabilities.add[k]; is_privileged_capability(capabilite)]
	count(path) > 0
}

# Only securityContext.privileged == true
isPrivilegedContainer(container, i, array_name, start_of_path) := path if {
	container.securityContext.privileged == true
	path1 = [sprintf("%v%v[%v].securityContext.capabilities.add[%v]", [start_of_path, array_name, format_int(i, 10), format_int(k, 10)]) | capabilite = container.securityContext.capabilities.add[k]; is_privileged_capability(capabilite)]
	count(path1) < 1
	path = [sprintf("%v%v[%v].securityContext.privileged", [start_of_path, array_name, format_int(i, 10)])]
}

# SYS_ADMIN capability && securityContext.privileged == true
isPrivilegedContainer(container, i, array_name, start_of_path) := path if {
	path1 = [sprintf("%v%v[%v].securityContext.capabilities.add[%v]", [start_of_path, array_name, format_int(i, 10), format_int(k, 10)]) | capabilite = container.securityContext.capabilities.add[k]; is_privileged_capability(capabilite)]
	count(path1) > 0
	container.securityContext.privileged == true
	path = array.concat(path1, [sprintf("%v%v[%v].securityContext.privileged", [start_of_path, array_name, format_int(i, 10)])])
}

# "ALL" adds every capability, SYS_ADMIN included
is_privileged_capability(capability) if {
	capability_name(capability) in {"SYS_ADMIN", "ALL"}
}

# The API server doesn't normalize capability names: containerd upper-cases
# them and CRI-O also takes them with a CAP_ prefix, so compare them that way.
# Only ALL itself (in any case) means all capabilities to them: CAP_ALL
# becomes the unknown CAP_CAP_ALL in containerd, so it is not read as ALL.
capability_name(capability) := upper(capability) if {
	upper(capability) == "CAP_ALL"
} else := trim_prefix(upper(capability), "CAP_")
