# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	resources := input[_]
	volumes_path := get_volumes_path(resources)
	volumes := [volume | some volume in object.get(resources, volumes_path, [])]
	driver_indices := [i |
		some i, volume in volumes
		volume.csi.driver == "secrets-store.csi.k8s.io"
	]
	not has_provider_class(volumes, driver_indices)

	alert_message := sprintf("%s: %v is not using external secret storage", [resources.kind, resources.metadata.name])
	fixed_paths := volume_fix_paths(concat(".", volumes_path), volumes, driver_indices)

	msga := {
		"alertMessage": alert_message,
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": fixed_paths,
		"alertObject": {"k8sApiObjects": [resources]},
	}
}

has_provider_class(volumes, driver_indices) if {
	some i in driver_indices
	provider_class := volumes[i].csi.volumeAttributes.secretProviderClass
	is_string(provider_class)
	provider_class != ""
}

# One configured volume satisfies the control, so repair only the first matching driver.
volume_fix_paths(path, volumes, driver_indices) := fixes if {
	i := min(driver_indices)
	fixes := [{"path": sprintf("%s[%d].csi.volumeAttributes.secretProviderClass", [path, i]), "value": "YOUR_VALUE"}]
} else := fixes if {
	# Suggest a new volume after the existing sources.
	prefix := sprintf("%s[%d]", [path, count(volumes)])
	fixes := [
		{"path": concat(".", [prefix, "name"]), "value": "YOUR_VOLUME_NAME"},
		{"path": concat(".", [prefix, "csi.driver"]), "value": "secrets-store.csi.k8s.io"},
		{"path": concat(".", [prefix, "csi.volumeAttributes.secretProviderClass"]), "value": "YOUR_VALUE"},
	]
}

# get_volume_path - get resource volumes paths for {"Deployment","ReplicaSet","DaemonSet","StatefulSet","Job"}
get_volumes_path(resources) := result if {
	resources_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	resources_kinds[resources.kind]
	result = ["spec", "template", "spec", "volumes"]
}

# get_volumes_path - get resource volumes paths for "Pod"
get_volumes_path(resources) := result if {
	resources.kind == "Pod"
	result = ["spec", "volumes"]
}

# get_volumes_path - get resource volumes paths for "CronJob"
get_volumes_path(resources) := result if {
	resources.kind == "CronJob"
	result = ["spec", "jobTemplate", "spec", "template", "spec", "volumes"]
}
