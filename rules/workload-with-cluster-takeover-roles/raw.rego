# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

deny contains msga if {
	wl := input[_]
	start_of_path := get_start_of_path(wl)
	wl_spec := object.get(wl, start_of_path, [])

	# get service account wl is using
	sa := input[_]
	sa.kind == "ServiceAccount"
	is_same_sa(wl_spec, sa.metadata, wl.metadata)

	# check service account token is mounted
	sa_token_available(wl_spec, sa)

	# check if sa has cluster takeover roles
	role := input[_]
	role.kind in ["Role", "ClusterRole"]
	is_takeover_role(role)

	rolebinding := input[_]
	rolebinding.kind in ["RoleBinding", "ClusterRoleBinding"]
	rolebinding.roleRef.name == role.metadata.name
	rolebinding.roleRef.kind == role.kind
	role_in_binding_scope(role, rolebinding)
	subject := rolebinding.subjects[j]
	subject_is_sa(subject, rolebinding, sa)

	deletePath := sprintf("subjects[%d]", [j])

	msga := {
		"alertMessage": sprintf("%v: %v in the following namespace: %v has cluster takeover roles", [wl.kind, wl.metadata.name, obj_namespace(wl)]),
		"packagename": "armo_builtins",
		"alertScore": 9,
		"alertObject": {"k8sApiObjects": [wl]},
		"relatedObjects": [
			{"object": sa},
			{
				"object": rolebinding,
				"deletePaths": [deletePath],
			},
			{"object": role},
		],
	}
}

get_start_of_path(workload) := start_of_path if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	spec_template_spec_patterns[workload.kind]
	start_of_path := ["spec", "template", "spec"]
}

get_start_of_path(workload) := start_of_path if {
	workload.kind == "Pod"
	start_of_path := ["spec"]
}

get_start_of_path(workload) := start_of_path if {
	workload.kind == "CronJob"
	start_of_path := ["spec", "jobTemplate", "spec", "template", "spec"]
}

# sa_token_available - the workload holds its ServiceAccount's API token:
# mounted automatically, or mounted by hand through a projected volume
sa_token_available(wl_spec, sa) if {
	is_sa_auto_mounted(wl_spec, sa)
}

sa_token_available(wl_spec, _) if {
	mounts_projected_api_token(wl_spec)
}

# mounts_projected_api_token - a container mounts the token file of a projected
# serviceAccountToken source without a custom audience. A token for another
# audience (e.g. a service mesh or Vault) is not accepted by the API server.
mounts_projected_api_token(wl_spec) if {
	containers := [container |
		some key in ["containers", "initContainers", "ephemeralContainers"]
		container := object.get(wl_spec, key, [])[_]
	]
	volume := wl_spec.volumes[_]
	source := volume.projected.sources[_]
	object.get(source.serviceAccountToken, "audience", "") == ""
	mount := containers[_].volumeMounts[_]
	mount.name == volume.name
	mount_exposes_file(mount, source.serviceAccountToken.path)
}

# mount_exposes_file - the mount exposes the file at file_path of its volume:
# the whole volume, or a subPath that is the file or a directory holding it.
# A subPathExpr with variables cannot be resolved from the spec.
mount_exposes_file(mount, file_path) if {
	sub_path := mount_sub_path(mount)
	path_in_dir(normalize_path(file_path), normalize_path(sub_path))
}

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

is_sa_auto_mounted(wl_spec, sa) if {
	# automountServiceAccountToken not in pod spec
	not wl_spec.automountServiceAccountToken == false
	not wl_spec.automountServiceAccountToken == true

	not sa.automountServiceAccountToken == false
}

is_sa_auto_mounted(wl_spec, sa) if {
	# automountServiceAccountToken set to true in pod spec
	wl_spec.automountServiceAccountToken == true
}

is_same_sa(wl_spec, sa_metadata, wl_metadata) if {
	service_account_name(wl_spec) == sa_metadata.name
	is_same_namespace(sa_metadata, wl_metadata)
}

# serviceAccount is the deprecated alias of serviceAccountName, which wins when
# both are set; with neither set the pod runs as the "default" service account
service_account_name(wl_spec) := wl_spec.serviceAccountName if {
	wl_spec.serviceAccountName != ""
} else := wl_spec.serviceAccount if {
	wl_spec.serviceAccount != ""
} else := "default"

# A manifest without metadata.namespace (yaml scans) is created in the
# namespace it is applied to, "default" unless another one is chosen.
# An empty namespace is the same as none.
obj_namespace(obj) := metadata_namespace(obj.metadata)

metadata_namespace(metadata) := namespace if {
	namespace := metadata.namespace
	not namespace in {"", null}
} else := "default"

# roleRef can name a Role only in the RoleBinding's own namespace
role_in_binding_scope(role, _) if role.kind == "ClusterRole"

role_in_binding_scope(role, rolebinding) if {
	role.kind == "Role"
	rolebinding.kind == "RoleBinding"
	obj_namespace(role) == obj_namespace(rolebinding)
}

# subject_is_sa - the subject grants its role to the ServiceAccount. A request with the
# token of a ServiceAccount has a user name and three groups, so a binding can name
# these instead of the ServiceAccount itself.
subject_is_sa(subject, rolebinding, sa) if {
	subject.kind == "ServiceAccount"
	subject.name == sa.metadata.name
	subject_namespace(subject, rolebinding) == obj_namespace(sa)
}

subject_is_sa(subject, _, sa) if {
	subject.kind == "User"
	subject.name == sprintf("system:serviceaccount:%v:%v", [obj_namespace(sa), sa.metadata.name])
}

subject_is_sa(subject, _, sa) if {
	subject.kind == "Group"
	subject.name in {
		"system:serviceaccounts",
		sprintf("system:serviceaccounts:%v", [obj_namespace(sa)]),
		"system:authenticated",
	}
}

# A RoleBinding can leave out the namespace of a ServiceAccount subject,
# which Kubernetes then resolves to the RoleBinding's own namespace
# ("default" for a RoleBinding manifest without one, as in yaml scans)
subject_namespace(subject, rolebinding) := namespace if {
	namespace := subject.namespace
	not namespace in {"", null}
} else := obj_namespace(rolebinding) if {
	rolebinding.kind == "RoleBinding"
}

# is_same_namespace supports cases where ns is not configured in the metadata
# for yaml scans
is_same_namespace(metadata1, metadata2) if {
	metadata_namespace(metadata1) == metadata_namespace(metadata2)
}

# look for rule allowing create/update workloads
is_takeover_role(role) if {
	takeover_resources := ["pods", "*"]
	takeover_verbs := ["create", "update", "patch", "*"]
	takeover_api_groups := ["", "*"]

	takeover_rule := [rule |
		rule = role.rules[i]
		rule.resources[a] in takeover_resources
		rule.verbs[b] in takeover_verbs
		rule.apiGroups[c] in takeover_api_groups
	]
	count(takeover_rule) > 0
}

# look for rule allowing secret access
is_takeover_role(role) if {
	takeover_resources := ["secrets", "*"]
	takeover_verbs := ["get", "list", "watch", "*"]
	takeover_api_groups := ["", "*"]
	rule := role.rules[i]

	takeover_rule := [rule |
		rule = role.rules[i]
		rule.resources[a] in takeover_resources
		rule.verbs[b] in takeover_verbs
		rule.apiGroups[c] in takeover_api_groups
	]
	count(takeover_rule) > 0
}
