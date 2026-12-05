# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

deny contains msga if {
	resource := input[_]
	not is_kubernetes_default_resource(resource)
	result := is_default_namespace(resource.metadata)
	failed_path := get_failed_path(result)
	fixed_path := get_fixed_path(result)
	msga := {
		"alertMessage": sprintf("%v: %v is in the 'default' namespace", [resource.kind, resource.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 3,
		"reviewPaths": failed_path,
		"failedPaths": failed_path,
		"fixPaths": fixed_path,
		"alertObject": {"k8sApiObjects": [resource]},
	}
}

is_default_namespace(metadata) := [failed_path, fixPath] if {
	metadata.namespace == "default"
	failed_path = "metadata.namespace"
	fixPath = ""
}

is_default_namespace(metadata) := [failed_path, fixPath] if {
	not metadata.namespace
	failed_path = ""
	fixPath = {"path": "metadata.namespace", "value": "YOUR_NAMESPACE"}
}

get_failed_path(paths) := [paths[0]] if {
	paths[0] != ""
} else := []

get_fixed_path(paths) := [paths[1]] if {
	paths[1] != ""
} else := []

# The default ServiceAccount is created in every namespace, default included, by
# the serviceaccount controller in kube-controller-manager, which recreates it if
# it is deleted, so it cannot be moved out of the default namespace. It is matched
# by its exact name. Whether it is used is covered by C-0189.
is_kubernetes_default_resource(resource) if {
	resource.kind == "ServiceAccount"
	resource.metadata.name == "default"
	resource.metadata.namespace == "default"
}
