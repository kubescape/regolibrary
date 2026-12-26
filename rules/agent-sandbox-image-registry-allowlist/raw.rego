# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	template := input[_]
	template.kind == "SandboxTemplate"

	containers := object.get(template, ["spec", "podTemplate", "spec", "containers"], [])
	container := containers[i]

	image := object.get(container, "image", "")
	image != ""
	not _image_in_allowed_list(image)

	path := sprintf("spec.podTemplate.spec.containers[%d].image", [i])

	msga := {
		"alertMessage": sprintf("SandboxTemplate '%v' container '%v' uses image '%v' from a registry not in the allowed list.", [object.get(template, ["metadata", "name"], "<unnamed>"), object.get(container, "name", "<unnamed>"), image]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [path],
		"reviewPaths": [path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [template]},
	}
}

deny contains msga if {
	template := input[_]
	template.kind == "SandboxTemplate"

	init_containers := object.get(template, ["spec", "podTemplate", "spec", "initContainers"], [])
	container := init_containers[i]

	image := object.get(container, "image", "")
	image != ""
	not _image_in_allowed_list(image)

	path := sprintf("spec.podTemplate.spec.initContainers[%d].image", [i])

	msga := {
		"alertMessage": sprintf("SandboxTemplate '%v' initContainer '%v' uses image '%v' from a registry not in the allowed list.", [object.get(template, ["metadata", "name"], "<unnamed>"), object.get(container, "name", "<unnamed>"), image]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [path],
		"reviewPaths": [path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [template]},
	}
}

_image_in_allowed_list(image) if {
	normalized_image := _normalized_image_candidates(image)[_]
	allowedlist := data.postureControlInputs.imageRepositoryAllowList
	registry := _lowercase_host_segment(allowedlist[_])
	_image_matches_registry(normalized_image, registry)
}

_normalized_image_candidates(image) := [
	sprintf("docker.io/library/%s", [image]),
	sprintf("docker.io/%s", [image]),
] if {
	parts := split(image, "/")
	count(parts) == 1
}

_normalized_image_candidates(image) := [_docker_host_wrapper(image)] if {
	parts := split(image, "/")
	count(parts) > 1
}

_lowercase_host_segment(value) := result if {
	parts := split(value, "/")
	count(parts) > 1
	rest := concat("/", array.slice(parts, 1, count(parts)))
	result := sprintf("%s/%s", [lower(parts[0]), rest])
}

_lowercase_host_segment(value) := lower(value) if {
	not contains(value, "/")
}

_image_matches_registry(image, registry) if {
	endswith(registry, "/")
	startswith(image, registry)
}

_image_matches_registry(image, registry) if {
	not endswith(registry, "/")
	startswith(image, sprintf("%s/", [registry]))
}

_image_matches_registry(image, registry) if {
	not endswith(registry, "/")
	contains(registry, "/")
	startswith(image, sprintf("%s:", [registry]))
}

_image_matches_registry(image, registry) if {
	not endswith(registry, "/")
	contains(registry, "/")
	startswith(image, sprintf("%s@", [registry]))
}

_image_matches_registry(image, registry) if {
	not endswith(registry, "/")
	image == registry
}

_docker_host_wrapper(image) := result if {
	parts := split(image, "/")
	count(parts) == 1
	result := sprintf("docker.io/library/%s", [image])
}

_docker_host_wrapper(image) := result if {
	parts := split(image, "/")
	count(parts) > 1
	first := parts[0]
	not _is_registry_host(first)
	result := sprintf("docker.io/%s", [image])
}

_docker_host_wrapper(image) := result if {
	parts := split(image, "/")
	count(parts) > 1
	first := parts[0]
	_is_registry_host(first)
	result := _lowercase_host_segment(image)
}

_is_registry_host(host) if {
	contains(host, ".")
}

_is_registry_host(host) if {
	contains(host, ":")
}

_is_registry_host("localhost")

# As in Docker's reference parser, a first segment with an uppercase letter is
# a registry host, not a Docker Hub namespace (namespaces are lowercase).
_is_registry_host(host) if {
	host != lower(host)
}
