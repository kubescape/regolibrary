# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Pod", "Job", "CronJob"}
	virtualservice := input[_]
	virtualservice.kind == "VirtualService"

	# Get the namescape of the VirtualService
	vs_ns := get_namespace(virtualservice)

	# Looping over the gateways of the VirtualService
	vs_gw_name := virtualservice.spec.gateways[_]

	# Get the namespace of the Gateway
	vs_gw = get_vs_gw_ns(vs_ns, vs_gw_name)

	# Check if the VirtualService is connected to a Gateway
	gateway := input[_]
	gateway.kind == "Gateway"
	gateway.metadata.name == vs_gw.name
	get_namespace(gateway) == vs_gw.namespace

	# print("Found the gateway that the virtualservice is connected to", gateway)

	# Either the gateway is exposed via LoadBalancer service OR has "public" suffix
	gateway_service := public_gateway_services(gateway, input)[_]

	# print("Gateway is public", gateway)

	# Check if the VirtualService is connected to an workload
	# First, find the service that the VirtualService is connected to
	connected_service := input[_]
	connected_service.kind == "Service"
	host := virtualservice.spec.http[i].route[j].destination.host
	get_fqsn(vs_ns, host) == service_hostname(get_namespace(connected_service), connected_service.metadata.name)

	# print("Found the service that the virtualservice is connected to", connected_service)

	# Check if the service is connected to a workload
	wl := input[_]
	is_same_namespace(connected_service, wl)
	spec_template_spec_patterns[wl.kind]
	pod := get_pod_spec(wl).spec
	wl_connected_to_service(pod, connected_service)

	# print("Found the workload that the service is connected to", wl)

	failedPaths := [sprintf("spec.http[%d].route[%d].destination.host", [i, j])]

	# print("Found the failed paths", failedPaths)

	msga := {
		"alertMessage": sprintf("workload '%v' is exposed through virtualservice '%v'", [wl.metadata.name, virtualservice.metadata.name]),
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertScore": 7,
		"alertObject": {"k8sApiObjects": [wl]},
		"relatedObjects": [
			{
				"object": virtualservice,
				"reviewPaths": failedPaths,
				"failedPaths": failedPaths,
			},
			{"object": gateway_service},
			{"object": gateway},
			{"object": connected_service},
		],
	}
}

# ====================================================================================

# more than one Service can match, such as an external and an internal load balancer
public_gateway_services(gateway, inputs) := {svc |
	some svc in inputs
	is_gateway_service(gateway, svc, inputs)
	is_public_gateway(gateway, svc)
}

is_gateway_service(gateway, svc, inputs) if {
	svc.kind == "Service"
	svc.metadata.namespace == "istio-system"
	service_pods := selected_pod_labels(service_selector(svc), svc, inputs)
	gateway_pods := selected_pod_labels(gateway.spec.selector, svc, inputs)
	leads_to_gateway_pods(gateway, svc, service_pods, gateway_pods)
}

# A Gateway selects pods, and so does a Service. They belong together if they select the same pod.
leads_to_gateway_pods(_, _, service_pods, gateway_pods) if count(service_pods & gateway_pods) > 0

# If the pods are not all in the input, a value of the Gateway selector on the Service is enough,
# also under another key: the pods can have the labels of both selectors.
leads_to_gateway_pods(gateway, svc, service_pods, gateway_pods) if {
	not select_different_pods(service_pods, gateway_pods)
	svc_selector := service_selector(svc)
	every key, value in gateway.spec.selector {
		object.get(svc_selector, key, value) == value
	}
	shares_label_value(gateway.spec.selector, svc, svc_selector)
}

select_different_pods(service_pods, gateway_pods) if {
	count(service_pods) > 0
	count(gateway_pods) > 0
	count(service_pods & gateway_pods) == 0
}

shares_label_value(gateway_selector, svc, _) if gateway_selector[_] == svc.metadata.labels[_]

shares_label_value(gateway_selector, _, svc_selector) if {
	some key, value in gateway_selector
	svc_selector[key] == value
}

# a selector can be missing or null
service_selector(svc) := svc.spec.selector if {
	is_object(svc.spec.selector)
} else := {}

# labels of the pods in the namespace of the Service that the selector selects
selected_pod_labels(selector, svc, inputs) := {labels |
	some wl in inputs
	labels := get_pod_spec(wl).spec.metadata.labels
	is_same_namespace(svc, wl)
	selects(selector, labels)
}

selects(selector, labels) if {
	count(selector) > 0
	every key, value in selector {
		labels[key] == value
	}
}

is_public_gateway(gateway, _) if endswith(gateway.metadata.name, "public")

is_public_gateway(_, svc) if is_exposed_service(svc)

get_namespace(obj) := namespace if {
	obj.metadata
	# regal ignore:redundant-existence-check
	obj.metadata.namespace
	namespace := obj.metadata.namespace
}

get_namespace(obj) := namespace if {
	not obj.metadata.namespace
	namespace := "default"
}

get_vs_gw_ns(vs_ns, vs_gw_name) := result if {
	count(split(vs_gw_name, "/")) == 2
	parts := split(vs_gw_name, "/")
	result := {"name": parts[1], "namespace": parts[0]}
}

get_vs_gw_ns(vs_ns, vs_gw_name) := {"name": vs_gw_name, "namespace": vs_ns} if {
	count(split(vs_gw_name, "/")) == 1
}

is_same_namespace(obj1, obj2) if {
	obj1.metadata.namespace == obj2.metadata.namespace
}

is_same_namespace(obj1, obj2) if {
	not obj1.metadata.namespace
	obj2.metadata.namespace == "default"
}

is_same_namespace(obj1, obj2) if {
	not obj2.metadata.namespace
	obj1.metadata.namespace == "default"
}

is_same_namespace(obj1, obj2) if {
	not obj1.metadata.namespace
	not obj2.metadata.namespace
}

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

svc_connected_to_virtualservice(svc, virtualservice) := result if {
	host := virtualservice.spec.http[i].route[j].destination.host
	svc.metadata.name == host
	result := [sprintf("spec.http[%d].route[%d].destination.host", [i, j])]
}

service_hostname(ns, name) := sprintf("%s.%s.svc.%s", [name, ns, domain]) if {
	domain := data.postureControlInputs.clusterDomain[0]
	is_string(domain)
	domain != ""
} else := sprintf("%s.%s.svc.cluster.local", [name, ns])

# Istio expands short names in the VirtualService namespace and leaves dotted hosts as given.
get_fqsn(ns, host) := service_hostname(ns, host) if {
	not contains(host, ".")
} else := host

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
