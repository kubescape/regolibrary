# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# returns subjects with a role that has a wildcard in the resources or verbs
deny contains msga if {
	subjectVector := input[_]
	role := subjectVector.relatedObjects[i]
	rolebinding := subjectVector.relatedObjects[j]
	endswith(role.kind, "Role")
	endswith(rolebinding.kind, "Binding")
	binding_references_role(rolebinding, role)
	not is_builtin_system_role(role)

	rule := role.rules[p]
	subject := rolebinding.subjects[k]
	is_same_subjects(subjectVector, subject, rolebinding)

	# rules for nonResourceURLs have verbs but no resources
	count(rule.resources) > 0
	wildcard_paths := [sprintf("relatedObjects[%d].rules[%d].%s[%d]", [i, p, field, l]) |
		some field in ["resources", "verbs"]
		rule[field][l] == "*"
	]
	count(wildcard_paths) > 0

	finalpath := array.concat(wildcard_paths, [
		sprintf("relatedObjects[%d].subjects[%d]", [j, k]),
		sprintf("relatedObjects[%d].roleRef.name", [j]),
	])

	msga := {
		"alertMessage": sprintf("Subject: %s-%s has %s %s with a wildcard in the resources or verbs", [subjectVector.kind, subjectVector.name, role.kind, role.metadata.name]),
		"alertScore": 3,
		"fixPaths": [],
		"reviewPaths": finalpath,
		"failedPaths": finalpath,
		"packagename": "armo_builtins",
		"alertObject": {
			"k8sApiObjects": [],
			"externalObjects": subjectVector,
		},
	}
}

# A binding is also paired with roles of the same name in other namespaces.
binding_references_role(rolebinding, role) if {
	rolebinding.roleRef.kind == role.kind
	rolebinding.roleRef.name == role.metadata.name
	same_namespace(rolebinding, role)
}

same_namespace(_, role) if role.kind == "ClusterRole"

same_namespace(rolebinding, role) if rolebinding.metadata.namespace == role.metadata.namespace

# In manifests the namespace can be missing, and is then not known.
same_namespace(rolebinding, _) if not rolebinding.metadata.namespace

same_namespace(_, role) if not role.metadata.namespace

# Kubernetes creates these roles and restores them when they are changed.
# cluster-admin has the label too, but can be bound to any subject.
is_builtin_system_role(role) if {
	startswith(role.metadata.name, "system:")
	role.metadata.labels["kubernetes.io/bootstrapping"] == "rbac-defaults"
}

# for service accounts
is_same_subjects(subjectVector, subject, rolebinding) if {
	subjectVector.kind == subject.kind
	subjectVector.name == subject.name
	subject_namespace(subjectVector, rolebinding) == subject_namespace(subject, rolebinding)
}

# for users/ groups
is_same_subjects(subjectVector, subject, _) if {
	subjectVector.kind == subject.kind
	subjectVector.kind in ["User", "Group"]
	subjectVector.name == subject.name
	subject_api_group(subjectVector) == subject_api_group(subject)
}

# Kubernetes sets this API group when a User or Group subject has none.
subject_api_group(subject) := "rbac.authorization.k8s.io" if object.get(subject, "apiGroup", "") == ""

subject_api_group(subject) := subject.apiGroup if subject.apiGroup != ""

# A RoleBinding can leave out the namespace of a ServiceAccount subject,
# which Kubernetes then resolves to the RoleBinding's own namespace
# ("default" for a RoleBinding manifest without one, as in yaml scans)
subject_namespace(subject, _) := subject.namespace

subject_namespace(subject, rolebinding) := object.get(rolebinding.metadata, "namespace", "default") if {
	subject.kind == "ServiceAccount"
	not subject.namespace
	rolebinding.kind == "RoleBinding"
}
