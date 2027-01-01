# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Pod", "Job", "CronJob"}
	httproute := input[_]
	httproute.kind in ["HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute"]
	may_be_attached(httproute)

	svc := input[_]
	svc.kind == "Service"

	# avoid duplicate alerts
	# if service is already exposed through NodePort or LoadBalancer workload will fail on that
	not is_exposed_service(svc)

	wl := input[_]
	is_same_namespace(wl.metadata, svc.metadata)
	spec_template_spec_patterns[wl.kind]
	pod := get_pod_spec(wl).spec
	wl_connected_to_service(pod, svc)

	result := svc_connected_to_httproute(svc, httproute)
	count(result) > 0

	msga := {
		"alertMessage": sprintf("workload '%v' is exposed through %v '%v'", [wl.metadata.name, lower(httproute.kind), httproute.metadata.name]),
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertScore": 7,
		"alertObject": {"k8sApiObjects": [wl]},
		"relatedObjects": [
			{
				"object": httproute,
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

svc_connected_to_httproute(svc, httproute) := [
	sprintf("spec.rules[%d].backendRefs[%d].name", [i, j]) |
	rule := httproute.spec.rules[i]
	ref := rule.backendRefs[j]
	backend_is_service(ref)
	backend_namespace(ref, httproute) == namespace_of(svc)
	svc.metadata.name == ref.name
	backend_reference_allowed(svc, httproute)
]

# kind defaults to "Service" and group to "" (core).
backend_is_service(ref) if {
	object.get(ref, "kind", "Service") == "Service"
	object.get(ref, "group", "") == ""
}

# A backendRef without a namespace points to the route's own namespace.
backend_namespace(ref, route) := object.get(ref, "namespace", namespace_of(route))

namespace_of(resource) := object.get(resource.metadata, "namespace", "default")

backend_reference_allowed(svc, route) if {
	namespace_of(svc) == namespace_of(route)
}

# A backend in another namespace needs a ReferenceGrant in the namespace of the Service.
backend_reference_allowed(svc, route) if {
	grant := input[_]
	grant.kind == "ReferenceGrant"
	startswith(grant.apiVersion, "gateway.networking.k8s.io/")
	namespace_of(grant) == namespace_of(svc)

	some from in grant.spec.from
	from.group == "gateway.networking.k8s.io"
	from.kind == route.kind
	from.namespace == namespace_of(route)

	some to in grant.spec.to
	to.group == ""
	to.kind == "Service"
	object.get(to, "name", svc.metadata.name) == svc.metadata.name
}

# A route is attached through its parentRefs, or to default Gateways when it asks
# for them. A parent without a status may still accept the route, for example in a
# file scan.
may_be_attached(route) if {
	some ref in route.spec.parentRefs
	not rejected(statuses_of_parent(route, ref))
}

may_be_attached(route) if {
	not object.get(route.spec, "useDefaultGateways", "None") in ["", "None"]
	not rejected(statuses_of_default_gateways(route))
}

statuses_of_parent(route, ref) := [accepted_status(parent, route) |
	some parent in route.status.parents
	parent_key(parent.parentRef, route) == parent_key(ref, route)
]

# Default Gateways are only listed in the status, not in parentRefs.
statuses_of_default_gateways(route) := [accepted_status(parent, route) |
	refs := {parent_key(ref, route) | some ref in route.spec.parentRefs}
	some parent in route.status.parents
	not parent_key(parent.parentRef, route) in refs
]

rejected(statuses) if {
	count(statuses) > 0
	every status in statuses {
		status == "False"
	}
}

accepted_status(parent, route) := status if {
	some condition in parent.conditions
	condition.type == "Accepted"
	is_current(condition, route)
	status := condition.status
} else := "Unknown"

# A condition set for an older generation says nothing about the route as it is now.
is_current(condition, route) if {
	not condition.observedGeneration
}

is_current(condition, route) if {
	not route.metadata.generation
}

is_current(condition, route) if {
	condition.observedGeneration == route.metadata.generation
}

# The fields that identify a parent, with the defaults of the Gateway API.
parent_key(ref, route) := [
	object.get(ref, "group", "gateway.networking.k8s.io"),
	object.get(ref, "kind", "Gateway"),
	object.get(ref, "namespace", namespace_of(route)),
	ref.name,
	object.get(ref, "sectionName", ""),
	object.get(ref, "port", 0),
]
