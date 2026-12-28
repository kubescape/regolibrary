# regal ignore:directory-package-mismatch 
package armo_builtins

import rego.v1

# input: pod
# apiversion: v1
# does:	returns the external facing services of that pod

deny contains msga if {
	path := "metadata.labels"
	pod := input[_]
	pod.kind == "Pod"
	podns := obj_namespace(pod)
	podname := pod.metadata.name
	labels := pod.metadata.labels
	service := input[_]
	service.kind == "Service"
	obj_namespace(service) == podns
	selector_matches(service.spec.selector, labels)

	hasSSHPorts(service, object.get(pod, "spec", {}))

	wlvector = {
		"name": pod.metadata.name,
		"namespace": podns,
		"kind": pod.kind,
		"relatedObjects": service,
	}
	msga := {
		"alertMessage": sprintf("pod %v/%v exposed by SSH services: %v", [podns, podname, service]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [path],
		"failedPaths": [path],
		"fixPaths": [],
		"alertObject": {
			"k8sApiObjects": [],
			"externalObjects": wlvector,
		},
	}
}

deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	path := "spec.template.metadata.labels"
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	labels := wl.spec.template.metadata.labels
	service := input[_]
	service.kind == "Service"
	obj_namespace(service) == obj_namespace(wl)
	selector_matches(service.spec.selector, labels)

	hasSSHPorts(service, object.get(wl, ["spec", "template", "spec"], {}))

	wlvector = {
		"name": wl.metadata.name,
		"namespace": obj_namespace(wl),
		"kind": wl.kind,
		"relatedObjects": service,
	}

	msga := {
		"alertMessage": sprintf("%v: %v is exposed by SSH services: %v", [wl.kind, wl.metadata.name, service]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [path],
		"failedPaths": [path],
		"alertObject": {
			"k8sApiObjects": [],
			"externalObjects": wlvector,
		},
	}
}

deny contains msga if {
	path := "spec.jobTemplate.spec.template.metadata.labels"
	wl := input[_]
	wl.kind == "CronJob"
	labels := wl.spec.jobTemplate.spec.template.metadata.labels
	service := input[_]
	service.kind == "Service"
	obj_namespace(service) == obj_namespace(wl)
	selector_matches(service.spec.selector, labels)

	hasSSHPorts(service, object.get(wl, ["spec", "jobTemplate", "spec", "template", "spec"], {}))

	wlvector = {
		"name": wl.metadata.name,
		"namespace": obj_namespace(wl),
		"kind": wl.kind,
		"relatedObjects": service,
	}

	msga := {
		"alertMessage": sprintf("%v: %v is exposed by SSH services: %v", [wl.kind, wl.metadata.name, service]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"reviewPaths": [path],
		"failedPaths": [path],
		"alertObject": {
			"k8sApiObjects": [],
			"externalObjects": wlvector,
		},
	}
}

# A manifest without metadata.namespace is created in the namespace it is
# applied to, so two such manifests applied together share it; like a
# cluster that defaults it, treat a missing namespace as "default".
obj_namespace(obj) := object.get(obj.metadata, "namespace", "default")

# A Service selects every pod whose labels contain all of the selector's
# key/value pairs; the pod may carry other labels too.
selector_matches(selector, labels) if {
	count(selector) > 0
	every key, value in selector {
		labels[key] == value
	}
}

hasSSHPorts(service, _) if {
	port := service.spec.ports[_]
	is_ssh_port(port.port)
}

hasSSHPorts(service, _) if {
	port := service.spec.ports[_]
	is_ssh_port(port.targetPort)
}

# A targetPort can name a container port instead of giving its number. The
# Service then sends traffic to the first port with that name and protocol in
# the pod's containers, then its sidecars, as Kubernetes resolves it (FindPort
# in k8s.io/endpointslice). Containers may repeat a port name.
hasSSHPorts(service, pod_spec) if {
	port := service.spec.ports[_]
	is_string(port.targetPort)
	matching_ports := [container_port |
		some container in serving_containers(pod_spec)
		some container_port in object.get(container, "ports", [])
		container_port.name == port.targetPort
		protocol(container_port) == protocol(port)
	]
	is_ssh_port(matching_ports[0].containerPort)
}

# Kubernetes defaults a port's protocol to TCP.
protocol(port) := object.get(port, "protocol", "TCP")

is_ssh_port(22) := true

is_ssh_port(2222) := true

# Init containers stop before the pod is ready, so a named port reaches one
# only when it is a sidecar (restartPolicy Always) that keeps running.
serving_containers(pod_spec) := array.concat(
	object.get(pod_spec, "containers", []),
	[container |
		some container in object.get(pod_spec, "initContainers", [])
		container.restartPolicy == "Always"
	],
)
