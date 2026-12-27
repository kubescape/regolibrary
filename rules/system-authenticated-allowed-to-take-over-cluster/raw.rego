# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

deny contains msga if {
	subjectVector := input[_]

	rolebinding := subjectVector.relatedObjects[j]
	endswith(rolebinding.kind, "Binding")

	subject := rolebinding.subjects[k]

	# Check if the subject is gourp
	subject.kind == "Group"

	# Check if the subject is system:authenticated
	subject.name == "system:authenticated"

	# Find the bound roles
	role := subjectVector.relatedObjects[i]
	endswith(role.kind, "Role")

	# Check if the role and rolebinding bound
	is_same_role_and_binding(role, rolebinding)

	# Check if the role has access to workloads, exec, attach, portforward
	grants_sensitive_access(role.rules[_], rolebinding)

	finalpath := [
		sprintf("relatedObjects[%d].subjects[%d]", [j, k]),
		sprintf("relatedObjects[%d].roleRef.name", [j]),
	]

	msga := {
		"alertMessage": "system:authenticated has sensitive roles",
		"alertScore": 5,
		"reviewPaths": finalpath,
		"failedPaths": finalpath,
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {
			"k8sApiObjects": [],
			"externalObjects": subjectVector,
		},
	}
}

grants_sensitive_access(rule, _) if {
	rule.resources[_] in ["*", "pods", "pods/exec", "*/exec", "pods/attach", "*/attach", "pods/portforward", "*/portforward", "deployments", "jobs", "cronjobs", "secrets"]
}

# Nodes are cluster scoped, so only a ClusterRoleBinding grants access to them.
grants_sensitive_access(rule, rolebinding) if {
	"nodes" in rule.resources
	rolebinding.kind == "ClusterRoleBinding"
}

# Reading a StatefulSet or DaemonSet does not give control over its pods, changing one does.
grants_sensitive_access(rule, _) if {
	rule.resources[_] in ["statefulsets", "daemonsets"]
	rule.apiGroups[_] in ["apps", "*"]
	rule.verbs[_] in ["create", "update", "patch", "*"]
}

is_same_role_and_binding(role, rolebinding) if {
	rolebinding.kind == "RoleBinding"
	role.kind == "Role"
	rolebinding.metadata.namespace == role.metadata.namespace
	rolebinding.roleRef.name == role.metadata.name
	rolebinding.roleRef.kind == role.kind
	startswith(role.apiVersion, rolebinding.roleRef.apiGroup)
}

is_same_role_and_binding(role, rolebinding) if {
	rolebinding.kind in ["RoleBinding", "ClusterRoleBinding"]
	role.kind == "ClusterRole"
	rolebinding.roleRef.name == role.metadata.name
	rolebinding.roleRef.kind == role.kind
	startswith(role.apiVersion, rolebinding.roleRef.apiGroup)
}
