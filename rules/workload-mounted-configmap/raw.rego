# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

deny contains msga if {
	resource := input[_]
	volumes_path := get_volumes_path(resource)
	volumes := object.get(resource, volumes_path, [])
	volume := volumes[i]
	source := mounted_configmaps(volume)[_]

	configMap := input[_]
	configMap.kind == "ConfigMap"
	configMap.metadata.name == source.name
	is_same_namespace(configMap.metadata, resource.metadata)

	containers_path := get_containers_paths(resource)[_]
	containers := object.get(resource, containers_path, [])
	container := containers[j]

	# check if volume is mounted
	mount := container.volumeMounts[k]
	mount.name == volume.name
	mount_exposes_source(mount, source, configMap)
	not is_overwritten(mount, source, configMap)

	failedPaths := sprintf("%s[%d].volumeMounts[%d]", [concat(".", containers_path), j, k])

	msga := object.union(remediation(resource, failedPaths, i, source, configMap), {
		"alertMessage": sprintf("%v: %v has mounted configMap", [resource.kind, resource.metadata.name]),
		"packagename": "armo_builtins",
		"failedPaths": [failedPaths],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [resource]},
		"relatedObjects": [{"object": configMap}],
	})
}

# names first, so that a volume without a ConfigMap does not walk over all objects
mounted_configmaps(volume) := direct | projected if {
	direct := {{"name": name} | name := volume.configMap.name}
	projected := {source |
		some index, projection in volume.projected.sources
		not is_injected_api_access(volume, projection)
		source := {
			"name": projection.configMap.name,
			"index": index,
			"shared": count(volume.projected.sources) > 1,
			"item_paths": [item.path | some item in projection.configMap.items],
			"later": array.slice(volume.projected.sources, index + 1, count(volume.projected.sources)),
		}
	}
}

# Every live pod gets such a volume with the CA of the API server, on OpenShift also with the service CA. Both come
# next to a token and with exactly these items. The same ConfigMap with other files is not what the platform mounts.
is_injected_api_access(volume, projection) if {
	startswith(volume.name, "kube-api-access-")
	volume.projected.sources[_].serviceAccountToken
	key := {"kube-root-ca.crt": "ca.crt", "openshift-service-ca.crt": "service-ca.crt"}[projection.configMap.name]
	[[item.key, item.path] | some item in projection.configMap.items] == [[key, key]]
}

# a volume of its own holds nothing else
mount_exposes_source(_, source, _) if not source.item_paths

mount_exposes_source(mount, source, obj) if {
	some file in projected_files(source.item_paths, obj)
	path_in_dir(normalize_path(file), normalize_path(mount_sub_path(mount)))
}

# the files are not known, for example because the keys are not in the scanned object
mount_exposes_source(_, source, obj) if count(projected_files(source.item_paths, obj)) == 0

# a subPathExpr with variables cannot be resolved from the spec
mount_exposes_source(mount, _, _) if not mount_sub_path(mount)

# without items, every key is a file
projected_files(item_paths, _) := item_paths if count(item_paths) > 0

projected_files([], obj) := [key |
	some field in ["data", "binaryData"]
	some key, _ in obj[field]
]

# The kubelet writes the sources in order, so a later one overwrites a file with the same path. Only a mount of one file
# is looked at: a folder or the whole volume can show other files too, and the advice there can be to delete a source.
is_overwritten(mount, source, obj) if {
	path := normalize_path(mount_sub_path(mount))
	files := {file | some file in projected_files(source.item_paths, obj); normalize_path(file) == path}
	count(files) > 0

	# a ConfigMap with unknown files can write the file again, and may not be reported: only what comes after it counts
	unknown := {i | some i, later in source.later; later.configMap; not has_known_files(later.configMap, obj.metadata)}
	sure := array.slice(source.later, max(unknown | {-1}) + 1, count(source.later))
	count(files - {file | some later in sure; some file in written_paths(later)}) == 0
}

# Without items the files are the keys. They can change, and a subPath mount keeps the file from the container start.
# A ConfigMap that is not in the input is not reported.
has_known_files(configMap, metadata) if {
	configMap.items[0]
	some obj in input
	obj.kind == "ConfigMap"
	obj.metadata.name == configMap.name
	is_same_namespace(obj.metadata, metadata)
}

# Only the files that are in every container: it does not start without the items of a source that is not optional.
# A clusterTrustBundle or podCertificate does not count: before Kubernetes 1.37 the API server drops it by default.
# The kubelet cleans only the paths of the downward API first. Of "key" and "./key" in other sources either can win.
written_paths(projection) := union({
	{normalize_path(item.path) | some item in projection.downwardAPI.items},
	{path | path := projection.serviceAccountToken.path},
	{item.path |
		some kind in ["configMap", "secret"]
		not projection[kind].optional == true
		some item in projection[kind].items
	},
})

# subPath is a literal path; only subPathExpr expands $(VAR) references
mount_sub_path(mount) := sub_path if {
	sub_path := mount.subPath
	sub_path != ""
} else := sub_path if {
	sub_path := object.get(mount, "subPathExpr", "")
	not contains(sub_path, "$(")
}

# normalize_path - drop empty and "." segments, so "./dir/." and "dir//" become "dir"
normalize_path(p) := concat("/", [segment |
	some segment in split(p, "/")
	not segment in {"", "."}
])

path_in_dir(_, "") := true

path_in_dir(file, dir) if file == dir

path_in_dir(file, dir) if startswith(file, concat("", [dir, "/"]))

# Other sources of a projected volume need the mount, so only this source can go.
# If a subPath of any container needs a file of this source, it cannot go alone: review only.
remediation(resource, mount_path, i, source, obj) := {"deletePaths": [], "reviewPaths": [mount_path]} if {
	source.shared
	volume := object.get(resource, get_volumes_path(resource), [])[i]
	container := object.get(resource, get_containers_paths(resource)[_], [])[_]
	mount := container.volumeMounts[_]
	mount.name == volume.name
	has_sub_path(mount)
	mount_exposes_source(mount, source, obj)
} else := {"deletePaths": [path]} if {
	source.shared
	path := sprintf("%s[%d].projected.sources[%d]", [concat(".", get_volumes_path(resource)), i, source.index])
} else := {"deletePaths": [mount_path]}

has_sub_path(mount) if {
	some field in ["subPath", "subPathExpr"]
	object.get(mount, field, "") != ""
}

# get_containers_paths - get resource container array paths for  {"Deployment","ReplicaSet","DaemonSet","StatefulSet","Job"}
get_containers_paths(resource) := result if {
	resource_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	resource_kinds[resource.kind]
	result = {
		["spec", "template", "spec", "containers"],
		["spec", "template", "spec", "initContainers"],
	}
}

# get_containers_paths - get resource container array paths for "Pod"
get_containers_paths(resource) := result if {
	resource.kind == "Pod"
	result = {
		["spec", "containers"],
		["spec", "initContainers"],
		["spec", "ephemeralContainers"],
	}
}

# get_containers_paths - get resource container array paths for  "CronJob"
get_containers_paths(resource) := result if {
	resource.kind == "CronJob"
	result = {
		["spec", "jobTemplate", "spec", "template", "spec", "containers"],
		["spec", "jobTemplate", "spec", "template", "spec", "initContainers"],
	}
}

# get_volume_path - get resource volumes paths for {"Deployment","ReplicaSet","DaemonSet","StatefulSet","Job"}
get_volumes_path(resource) := result if {
	resource_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	resource_kinds[resource.kind]
	result = ["spec", "template", "spec", "volumes"]
}

# get_volumes_path - get resource volumes paths for "Pod"
get_volumes_path(resource) := result if {
	resource.kind == "Pod"
	result = ["spec", "volumes"]
}

# get_volumes_path - get resource volumes paths for "CronJob"
get_volumes_path(resource) := result if {
	resource.kind == "CronJob"
	result = ["spec", "jobTemplate", "spec", "template", "spec", "volumes"]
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
