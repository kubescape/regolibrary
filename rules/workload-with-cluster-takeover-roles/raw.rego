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

	rolebinding := input[_]
	rolebinding.kind in ["RoleBinding", "ClusterRoleBinding"]
	rolebinding.roleRef.name == role.metadata.name
	rolebinding.roleRef.kind == role.kind
	role_in_binding_scope(role, rolebinding)
	is_takeover_role(role, rolebinding)
	rolebinding.subjects[j].kind == "ServiceAccount"
	rolebinding.subjects[j].name == sa.metadata.name
	subject_namespace(rolebinding.subjects[j], rolebinding) == obj_namespace(sa)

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
is_takeover_role(role, _) if {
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
is_takeover_role(role, _) if {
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

# look for rule allowing another way to run code as, or to get the rights of, another account
is_takeover_role(role, rolebinding) if {
	rule := role.rules[_]
	grants_takeover(rule.apiGroups[_], rule.resources[_], rule.verbs[_], rolebinding)
}

grants_takeover(api_group, resource, verb, _) if {
	some group in ["", "apps", "batch", "rbac.authorization.k8s.io"]
	api_group in [group, "*"]
	is_takeover_action(group, resource, verb)
}

# These resources are cluster scoped, so a RoleBinding does not grant access to them.
grants_takeover(api_group, resource, verb, rolebinding) if {
	rolebinding.kind == "ClusterRoleBinding"
	some group in ["", "rbac.authorization.k8s.io"]
	api_group in [group, "*"]
	is_cluster_takeover_action(group, resource, verb)
}

# A controller creates pods from its template, with any ServiceAccount of the namespace.
is_takeover_action("apps", resource, verb) if {
	resource in ["deployments", "replicasets", "daemonsets", "statefulsets", "*"]
	verb in ["create", "update", "patch", "*"]
}

is_takeover_action("", "replicationcontrollers", verb) if verb in ["create", "update", "patch", "*"]

is_takeover_action("batch", resource, verb) if {
	resource in ["cronjobs", "*"]
	verb in ["create", "update", "patch", "*"]
}

# The pod template of an existing Job can't be changed to run something else.
is_takeover_action("batch", "jobs", verb) if verb in ["create", "*"]

is_takeover_action("", resource, verb) if {
	resource in ["pods/exec", "*/exec"]
	verb in ["create", "get", "*"]
}

is_takeover_action("", resource, verb) if {
	resource in ["pods/ephemeralcontainers", "*/ephemeralcontainers"]
	verb in ["update", "patch", "*"]
}

is_takeover_action("", resource, verb) if {
	resource in ["serviceaccounts/token", "*/token"]
	verb in ["create", "*"]
}

is_takeover_action("", resource, verb) if {
	resource in ["serviceaccounts", "*"]
	verb in ["impersonate", "*"]
}

# A RoleBinding can grant "bind" on ClusterRoles: it allows binding them in its namespace.
is_takeover_action("rbac.authorization.k8s.io", resource, verb) if {
	resource in ["clusterroles", "roles", "*"]
	verb in ["bind", "*"]
}

is_takeover_action("rbac.authorization.k8s.io", resource, verb) if {
	resource in ["roles", "*"]
	verb in ["escalate", "*"]
}

is_cluster_takeover_action("", resource, verb) if {
	resource in ["users", "groups"]
	verb in ["impersonate", "*"]
}

is_cluster_takeover_action("", resource, verb) if {
	resource in ["nodes/proxy", "*/proxy"]
	verb in ["get", "create", "*"]
}

is_cluster_takeover_action("rbac.authorization.k8s.io", "clusterroles", "escalate")
