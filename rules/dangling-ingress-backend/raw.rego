# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	ingress := input[_]
	ingress.kind == "Ingress"
	path := ingress.spec.rules[i].http.paths[j]
	service := object.get(path.backend, "service", {})
	service_name := service.name
	namespace := object.get(ingress.metadata, "namespace", "default")

	not service_exists(service_name, namespace, input)
	not is_alb_action(ingress, service)

	msga := {
		"alertMessage": sprintf("Ingress '%v' backend Service '%v' does not exist in namespace '%v'", [ingress.metadata.name, service_name, namespace]),
		"packagename": "armo_builtins",
		"failedPaths": [sprintf("spec.rules[%d].http.paths[%d].backend.service.name", [i, j])],
		"reviewPaths": [sprintf("spec.rules[%d].http.paths[%d].backend.service.name", [i, j])],
		"fixPaths": [],
		"alertScore": 4,
		"alertObject": {"k8sApiObjects": [ingress]},
	}
}

deny contains msga if {
	ingress := input[_]
	ingress.kind == "Ingress"
	service := object.get(ingress.spec, "defaultBackend", {}).service
	service_name := service.name
	namespace := object.get(ingress.metadata, "namespace", "default")

	not service_exists(service_name, namespace, input)
	not is_alb_action(ingress, service)

	msga := {
		"alertMessage": sprintf("Ingress '%v' defaultBackend Service '%v' does not exist in namespace '%v'", [ingress.metadata.name, service_name, namespace]),
		"packagename": "armo_builtins",
		"failedPaths": ["spec.defaultBackend.service.name"],
		"reviewPaths": ["spec.defaultBackend.service.name"],
		"fixPaths": [],
		"alertScore": 4,
		"alertObject": {"k8sApiObjects": [ingress]},
	}
}

service_exists(name, namespace, resources) if {
	svc := resources[_]
	svc.kind == "Service"
	svc_namespace := object.get(svc.metadata, "namespace", "default")
	svc_namespace == namespace
	svc.metadata.name == name
}

# The AWS Load Balancer Controller reads a backend with the port name "use-annotation" as an action
# (redirect, fixed response, forward) from the annotation of the same name, not as a Service.
is_alb_action(ingress, service) if {
	service.port.name == "use-annotation"
	action := sprintf("alb.ingress.kubernetes.io/actions.%s", [service.name])
	object.get(ingress.metadata.annotations, action, "") != ""
}
