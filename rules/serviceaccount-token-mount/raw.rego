# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

deny contains msga if {
	wl := input[_]
	start_of_path := get_beginning_of_path(wl)
	spec := object.get(wl, start_of_path, [])

	sa := input[_]
	sa.kind == "ServiceAccount"
	is_same_sa(spec, sa.metadata.name)
	is_same_namespace(sa.metadata, wl.metadata)
	has_service_account_binding(sa)
	result := is_sa_auto_mounted_and_bound(spec, start_of_path, sa)

	failed_path := get_failed_path(result)
	fixed_path := get_fixed_path(result)

	msga := {
		"alertMessage": sprintf("%v: %v in the following namespace: %v mounts service account tokens by default", [wl.kind, wl.metadata.name, metadata_namespace(wl.metadata)]),
		"packagename": "armo_builtins",
		"alertScore": 9,
		"fixPaths": fixed_path,
		"reviewPaths": failed_path,
		"failedPaths": failed_path,
		"alertObject": {"k8sApiObjects": [wl]},
		"relatedObjects": [{"object": sa}],
	}
}

get_beginning_of_path(workload) := start_of_path if {
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	spec_template_spec_patterns[workload.kind]
	start_of_path := ["spec", "template", "spec"]
}

get_beginning_of_path(workload) := start_of_path if {
	workload.kind == "Pod"
	start_of_path := ["spec"]
}

get_beginning_of_path(workload) := start_of_path if {
	workload.kind == "CronJob"
	start_of_path := ["spec", "jobTemplate", "spec", "template", "spec"]
}

#  -- ----     For workloads     -- ----
is_sa_auto_mounted_and_bound(spec, start_of_path, sa) := [failed_path, fix_path] if {
	# automountServiceAccountToken not in pod spec
	not spec.automountServiceAccountToken == false
	not spec.automountServiceAccountToken == true

	not sa.automountServiceAccountToken == false

	fix_path = {"path": sprintf("%v.automountServiceAccountToken", [concat(".", start_of_path)]), "value": "false"}
	failed_path = ""
}

is_sa_auto_mounted_and_bound(spec, start_of_path, sa) := [failed_path, fix_path] if {
	# automountServiceAccountToken set to true in pod spec
	spec.automountServiceAccountToken == true

	failed_path = sprintf("%v.automountServiceAccountToken", [concat(".", start_of_path)])
	fix_path = ""
}

get_failed_path(paths) := [paths[0]] if {
	paths[0] != ""
} else := []

get_fixed_path(paths) := [paths[1]] if {
	paths[1] != ""
} else := []

is_same_sa(spec, serviceAccountName) if {
	service_account_name(spec) == serviceAccountName
}

# serviceAccount is the deprecated alias of serviceAccountName, which wins when
# both are set; with neither set the pod runs as the "default" service account
service_account_name(spec) := spec.serviceAccountName if {
	spec.serviceAccountName != ""
} else := spec.serviceAccount if {
	spec.serviceAccount != ""
} else := "default"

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

# checks if RoleBinding/ClusterRoleBinding has a bind with the given ServiceAccount
has_service_account_binding(service_account) if {
	role_bindings := [role_binding | role_binding = input[_]; endswith(role_binding.kind, "Binding")]
	role_binding := role_bindings[_]

	# name, namespace and kind must all come from the same subject
	subject := role_binding.subjects[_]
	subject.kind == "ServiceAccount"
	subject.name == service_account.metadata.name

	# a ServiceAccount manifest without a namespace (yaml scans) is in "default" as well
	subject_namespace(subject, role_binding) == metadata_namespace(service_account.metadata)
}

# checks if RoleBinding/ClusterRoleBinding has a bind with the system:authenticated group
# which gives access to all authenticated users, including service accounts
has_service_account_binding(service_account) if {
	role_bindings := [role_binding | role_binding = input[_]; endswith(role_binding.kind, "Binding")]
	role_binding := role_bindings[_]
	role_binding.subjects[_].name == "system:authenticated"
}

# checks if RoleBinding/ClusterRoleBinding has a bind with the "system:serviceaccounts" group
# which gives access to all service accounts
has_service_account_binding(service_account) if {
	role_bindings := [role_binding | role_binding = input[_]; endswith(role_binding.kind, "Binding")]
	role_binding := role_bindings[_]
	role_binding.subjects[_].name == "system:serviceaccounts"
}

# checks if RoleBinding/ClusterRoleBinding has a bind with the group of all
# service accounts in the namespace of the given ServiceAccount
has_service_account_binding(service_account) if {
	role_bindings := [role_binding | role_binding = input[_]; endswith(role_binding.kind, "Binding")]
	subject := role_bindings[_].subjects[_]
	subject.kind == "Group"
	subject.name == sprintf("system:serviceaccounts:%v", [metadata_namespace(service_account.metadata)])
}

# checks if RoleBinding/ClusterRoleBinding has a bind with the user name of the ServiceAccount
has_service_account_binding(service_account) if {
	namespace := metadata_namespace(service_account.metadata)
	user_name := sprintf("system:serviceaccount:%v:%v", [namespace, service_account.metadata.name])
	role_bindings := [role_binding | role_binding = input[_]; endswith(role_binding.kind, "Binding")]
	subject := role_bindings[_].subjects[_]
	subject.kind == "User"
	subject.name == user_name
}

# A RoleBinding can leave out the namespace of a ServiceAccount subject,
# which Kubernetes then resolves to the RoleBinding's own namespace
# ("default" for a RoleBinding manifest without one, as in yaml scans)
subject_namespace(subject, _) := subject.namespace

subject_namespace(subject, rolebinding) := metadata_namespace(rolebinding.metadata) if {
	subject.kind == "ServiceAccount"
	not subject.namespace
	rolebinding.kind == "RoleBinding"
}

metadata_namespace(metadata) := object.get(metadata, "namespace", "default")
