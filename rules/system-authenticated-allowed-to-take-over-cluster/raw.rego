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
	some group in ["", "apps", "batch"]
	rule.apiGroups[_] in [group, "*"]
	is_sensitive_resource(group, rule.resources[_])
}

# Nodes are cluster scoped, so only a ClusterRoleBinding grants access to them.
grants_sensitive_access(rule, rolebinding) if {
	"nodes" in rule.resources
	rule.apiGroups[_] in ["", "*"]
	rolebinding.kind == "ClusterRoleBinding"
}

# Reading a workload controller does not give control over its pods, changing one does.
grants_sensitive_access(rule, _) if {
	rule.resources[_] in ["statefulsets", "daemonsets", "replicasets"]
	rule.apiGroups[_] in ["apps", "*"]
	rule.verbs[_] in ["create", "update", "patch", "*"]
}

# These resources are sensitive only with certain verbs.
grants_sensitive_access(rule, _) if {
	some group in ["", "rbac.authorization.k8s.io"]
	rule.apiGroups[_] in [group, "*"]
	is_sensitive_action(group, rule.resources[_], rule.verbs[_])
}

# The same for cluster scoped resources, which a RoleBinding does not grant access to.
grants_sensitive_access(rule, rolebinding) if {
	rolebinding.kind == "ClusterRoleBinding"
	some group in ["", "rbac.authorization.k8s.io"]
	rule.apiGroups[_] in [group, "*"]
	is_sensitive_cluster_action(group, rule.resources[_], rule.verbs[_])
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

# The same resource name in another API group is another resource, such as pods in metrics.k8s.io.
is_sensitive_resource("", resource) if {
	resource in ["*", "pods", "pods/exec", "*/exec", "pods/attach", "*/attach", "pods/portforward", "*/portforward", "secrets"]
}

is_sensitive_resource("apps", resource) if resource in ["*", "deployments"]

is_sensitive_resource("batch", resource) if resource in ["*", "jobs", "cronjobs"]

is_sensitive_action("", resource, verb) if {
	resource in ["serviceaccounts/token", "*/token"]
	verb in ["create", "*"]
}

is_sensitive_action("", "serviceaccounts", verb) if verb in ["impersonate", "*"]

is_sensitive_action("", resource, verb) if {
	resource in ["pods/ephemeralcontainers", "*/ephemeralcontainers"]
	verb in ["update", "patch", "*"]
}

is_sensitive_action("", "replicationcontrollers", verb) if verb in ["create", "update", "patch", "*"]

# A RoleBinding can grant "bind" on ClusterRoles: it allows binding them in its namespace.
is_sensitive_action("rbac.authorization.k8s.io", resource, verb) if {
	resource in ["clusterroles", "roles", "*"]
	verb in ["bind", "*"]
}

is_sensitive_action("rbac.authorization.k8s.io", resource, verb) if {
	resource in ["roles", "*"]
	verb in ["escalate", "*"]
}

is_sensitive_cluster_action("", resource, verb) if {
	resource in ["users", "groups"]
	verb in ["impersonate", "*"]
}

is_sensitive_cluster_action("", resource, verb) if {
	resource in ["nodes/proxy", "*/proxy"]
	verb in ["get", "create", "*"]
}

is_sensitive_cluster_action("rbac.authorization.k8s.io", "clusterroles", "escalate")
