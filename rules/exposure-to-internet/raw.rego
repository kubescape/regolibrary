# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# Checks if NodePort or LoadBalancer is connected to a workload to expose something
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Pod", "Job", "CronJob"}
	failPath := ["spec.type"]
	service := input[_]
	service.kind == "Service"
	is_exposed_service(service)

	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	is_same_namespace(wl.metadata, service.metadata)
	pod := get_pod_spec(wl).spec
	wl_connected_to_service(pod, service)
	service_target_port_resolves(pod, service)
	msga := {
		"alertMessage": sprintf("workload '%v' is exposed through service '%v'", [wl.metadata.name, service.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"fixPaths": [],
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
		"relatedObjects": [{
			"object": service,
			"reviewPaths": failPath,
			"failedPaths": failPath,
		}],
	}
}

# Checks if Ingress is connected to a service and a workload to expose something
deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Pod", "Job", "CronJob"}
	ingress := input[_]
	ingress.kind == "Ingress"

	svc := input[_]
	svc.kind == "Service"

	# Make sure that they belong to the same namespace
	svc.metadata.namespace == ingress.metadata.namespace

	# avoid duplicate alerts
	# if service is already exposed through NodePort or LoadBalancer workload will fail on that
	not is_exposed_service(svc)

	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	is_same_namespace(wl.metadata, svc.metadata)
	wl_connected_to_service(wl, svc)
	pod := get_pod_spec(wl).spec

	result := svc_connected_to_ingress(svc, ingress, pod)

	msga := {
		"alertMessage": sprintf("workload '%v' is exposed through ingress '%v'", [wl.metadata.name, ingress.metadata.name]),
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertScore": 7,
		"alertObject": {"k8sApiObjects": [wl]},
		"relatedObjects": [
			{
				"object": ingress,
				"reviewPaths": result,
				"failedPaths": result,
			},
			{"object": svc},
		],
	}
}

# ====================================================================================

is_exposed_service(svc) if {
	svc.spec.type == "NodePort"
}

is_exposed_service(svc) if {
	svc.spec.type == "LoadBalancer"
}

wl_connected_to_service(wl, svc) if {
	count({x | svc.spec.selector[x] == wl.metadata.labels[x]}) == count(svc.spec.selector)
}

wl_connected_to_service(wl, svc) if {
	wl.spec.selector.matchLabels == svc.spec.selector
}

wl_connected_to_service(wl, svc) if {
	count({x | svc.spec.selector[x] == wl.spec.template.metadata.labels[x]}) == count(svc.spec.selector)
}

service_target_port_resolves(pod, service) if {
	port := service.spec.ports[_]
	target_port_resolves(pod, port)
}

# A numeric or omitted targetPort needs no lookup. A named one only resolves
# when a serving container declares a port with that name and the same
# protocol; otherwise the Service has no endpoints for that port.
target_port_resolves(_, port) if {
	not is_string(port.targetPort)
}

target_port_resolves(pod, port) if {
	is_string(port.targetPort)
	container_port := serving_container_ports(pod)[_]
	container_port.name == port.targetPort
	service_port_protocol(port) == container_port_protocol(container_port)
}

# Kubernetes looks a named targetPort up in the regular containers and in
# native sidecars (init containers with restartPolicy Always). Ordinary init
# containers have exited by the time the Pod serves traffic.
serving_container_ports(pod) := array.concat(
	[p | p := pod.spec.containers[_].ports[_]],
	[p |
		c := pod.spec.initContainers[_]
		c.restartPolicy == "Always"
		p := c.ports[_]
	],
)

service_port_protocol(port) := object.get(port, "protocol", "TCP")

container_port_protocol(port) := object.get(port, "protocol", "TCP")

svc_connected_to_ingress(svc, ingress, pod) := result if {
	rule_paths := [path |
		backend := ingress.spec.rules[i].http.paths[j].backend
		backend_reaches_pod(backend, svc, pod)
		path := sprintf("spec.rules[%d].http.paths[%d].backend.service.name", [i, j])
	]

	# The default backend gets every request that no rule matches
	default_backend_path := [path |
		backend_reaches_pod(ingress.spec.defaultBackend, svc, pod)
		path := "spec.defaultBackend.service.name"
	]
	result := array.concat(rule_paths, default_backend_path)
	count(result) > 0
}

# The backend routes to a port of svc, and that port's target resolves in the pod
backend_reaches_pod(backend, svc, pod) if {
	backend.service.name == svc.metadata.name
	port := svc.spec.ports[_]
	backend_selects_port(backend.service.port, port)
	target_port_resolves(pod, port)
}

backend_selects_port(backend_port, port) if {
	backend_port.number == port.port
}

backend_selects_port(backend_port, port) if {
	backend_port.name == port.name
}

is_same_namespace(metadata1, metadata2) if {
	metadata1.namespace == metadata2.namespace
}

is_same_namespace(metadata1, metadata2) if {
	not metadata1.namespace
	not metadata2.namespace
}

is_same_namespace(metadata1, metadata2) if {
	not metadata2.namespace
	metadata1.namespace == "default"
}

is_same_namespace(metadata1, metadata2) if {
	not metadata1.namespace
	metadata2.namespace == "default"
}

# get_volume - get resource spec paths for {"Deployment","ReplicaSet","DaemonSet","StatefulSet","Job"}
get_pod_spec(resources) := result if {
	resources_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	resources_kinds[resources.kind]
	result = {"spec": resources.spec.template, "start_of_path": "spec.template."}
}

# get_volume - get resource spec paths for "Pod"
get_pod_spec(resources) := result if {
	resources.kind == "Pod"
	result = {"spec": resources, "start_of_path": ""}
}

# get_volume - get resource spec paths for "CronJob"
get_pod_spec(resources) := result if {
	resources.kind == "CronJob"
	result = {"spec": resources.spec.jobTemplate.spec.template, "start_of_path": "spec.jobTemplate.spec.template."}
}
