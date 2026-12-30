# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

### POD ###

# Fails if securityContext.fsGroupChangePolicy does not have an allowed value
deny contains msga if {
	# verify the object kind
	pod := input[_]
	pod.kind == "Pod"
	not is_windows_pod(pod.spec)

	# check securityContext has fsGroupChangePolicy set
	not fsGroupChangePolicySetProperly(object.get(pod.spec, "securityContext", {}))

	msga := {
		"alertMessage": sprintf("Pod: %v does not set 'securityContext.fsGroupChangePolicy' with allowed value", [pod.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [{"path": "spec.securityContext.fsGroupChangePolicy", "value": "Always"}],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

### WORKLOAD ###

# Fails if securityContext.fsGroupChangePolicy does not have an allowed value
deny contains msga if {
	manifest_kind := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	# verify the object kind
	wl := input[_]
	manifest_kind[wl.kind]
	not is_windows_pod(wl.spec.template.spec)

	# check securityContext has fsGroupChangePolicy set
	not fsGroupChangePolicySetProperly(object.get(wl.spec.template.spec, "securityContext", {}))

	msga := {
		"alertMessage": sprintf("Workload: %v does not set 'securityContext.fsGroupChangePolicy' with allowed value", [wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [{"path": "spec.template.spec.securityContext.fsGroupChangePolicy", "value": "Always"}],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

### CRONJOB ###

# Fails if securityContext.fsGroupChangePolicy does not have an allowed value
deny contains msga if {
	# verify the object kind
	cj := input[_]
	cj.kind == "CronJob"
	not is_windows_pod(cj.spec.jobTemplate.spec.template.spec)

	# check securityContext has fsGroupChangePolicy set
	not fsGroupChangePolicySetProperly(object.get(cj.spec.jobTemplate.spec.template.spec, "securityContext", {}))

	msga := {
		"alertMessage": sprintf("CronJob: %v does not set 'securityContext.fsGroupChangePolicy' with allowed value", [cj.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [{"path": "spec.jobTemplate.spec.template.spec.securityContext.fsGroupChangePolicy", "value": "Always"}],
		"alertObject": {"k8sApiObjects": [cj]},
	}
}

# fsGroupChangePolicySetProperly checks if applied value is set as appropriate [Always|OnRootMismatch]
fsGroupChangePolicySetProperly(securityContext) if {
	regex.match(securityContext.fsGroupChangePolicy, "Always|OnRootMismatch")
} else := false

# The API server rejects fsGroupChangePolicy in a pod with spec.os.name set to windows
# (validateWindows in pkg/apis/core/validation), so such a pod can't apply the
# fix and is not evaluated here.
is_windows_pod(spec) if {
	spec.os.name == "windows"
}

is_windows_pod(spec) if {
	spec.nodeSelector["kubernetes.io/os"] == "windows"
}
