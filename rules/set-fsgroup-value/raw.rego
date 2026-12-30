# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

### POD ###

# Fails if securityContext.fsGroup does not have a values >= 0
deny contains msga if {
	securityContextPath := "spec.securityContext"
	# verify the object kind
	pod := input[_]
	pod.kind == "Pod"
	not is_windows_pod(pod.spec)

	# check securityContext has fsGroup set properly
	not fsGroupSetProperly(object.get(pod.spec, "securityContext", {}))

	fixPaths = [{"path": sprintf("%v.fsGroup", [securityContextPath]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Pod: %v does not set 'securityContext.fsGroup' with allowed value", [pod.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPaths,
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

### CRONJOB ###

# Fails if securityContext.fsGroup does not have a values >= 0
deny contains msga if {
	securityContextPath := "spec.jobTemplate.spec.template.spec.securityContext"
	# verify the object kind
	cj := input[_]
	cj.kind == "CronJob"
	not is_windows_pod(cj.spec.jobTemplate.spec.template.spec)

	# check securityContext has fsGroup set properly
	not fsGroupSetProperly(object.get(cj.spec.jobTemplate.spec.template.spec, "securityContext", {}))

	fixPaths = [{"path": sprintf("%v.fsGroup", [securityContextPath]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("CronJob: %v does not set 'securityContext.fsGroup' with allowed value", [cj.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPaths,
		"alertObject": {"k8sApiObjects": [cj]},
	}
}

### WORKLOAD ###

# Fails if securityContext.fsGroup does not have a values >= 0
deny contains msga if {
	manifest_kind := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	securityContextPath := "spec.template.spec.securityContext"
	# verify the object kind
	wl := input[_]
	manifest_kind[wl.kind]
	not is_windows_pod(wl.spec.template.spec)

	# check securityContext has fsGroup set properly
	not fsGroupSetProperly(object.get(wl.spec.template.spec, "securityContext", {}))

	fixPaths = [{"path": sprintf("%v.fsGroup", [securityContextPath]), "value": "YOUR_VALUE"}]

	msga := {
		"alertMessage": sprintf("Workload: %v does not set 'securityContext.fsGroup' with allowed value", [wl.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": fixPaths,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# fsGroupSetProperly checks if fsGroup has a value >= 0.
fsGroupSetProperly(securityContext) if {
	securityContext.fsGroup >= 0
} else := false

# The API server rejects fsGroup in a pod with spec.os.name set to windows
# (validateWindows in pkg/apis/core/validation), so such a pod can't apply the
# fix and is not evaluated here.
is_windows_pod(spec) if {
	spec.os.name == "windows"
}

is_windows_pod(spec) if {
	spec.nodeSelector["kubernetes.io/os"] == "windows"
}
