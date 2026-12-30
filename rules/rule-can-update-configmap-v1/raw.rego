# regal ignore:directory-package-mismatch 
package armo_builtins

import rego.v1

# Fails if user can modify all configmaps
deny contains msga if {
	verbs := ["update", "patch", "*"]
	api_groups := ["", "*"]
	resources := ["configmaps", "*"]
	subjectVector := input[_]
	role := subjectVector.relatedObjects[i]
	rolebinding := subjectVector.relatedObjects[j]
	endswith(role.kind, "Role")
	endswith(rolebinding.kind, "Binding")

	rule := role.rules[p]
	subject := rolebinding.subjects[k]
	is_same_subjects(subjectVector, subject, rolebinding)
	grants_access_to_kube_system(rolebinding)

	rule_path := sprintf("relatedObjects[%d].rules[%d]", [i, p])

	verb_path := [sprintf("%s.verbs[%d]", [rule_path, l]) | verb = rule.verbs[l]; verb in verbs]
	count(verb_path) > 0

	api_groups_path := [sprintf("%s.apiGroups[%d]", [rule_path, a]) | apiGroup = rule.apiGroups[a]; apiGroup in api_groups]
	count(api_groups_path) > 0

	not rule.resourceNames
	resources_path := [sprintf("%s.resources[%d]", [rule_path, l]) | resource = rule.resources[l]; resource in resources]
	count(resources_path) > 0

	path := array.concat(resources_path, verb_path)
	path2 := array.concat(path, api_groups_path)
	finalpath := array.concat(path2, [
		sprintf("relatedObjects[%d].subjects[%d]", [j, k]),
		sprintf("relatedObjects[%d].roleRef.name", [j]),
	])

	msga := {
		"alertMessage": sprintf("Subject: %s-%s can modify 'coredns' configmap", [subjectVector.kind, subjectVector.name]),
		"alertScore": 3,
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

# Fails if user  can modify the 'coredns' configmap (default for coredns)
deny contains msga if {
	verbs := ["update", "patch", "*"]
	api_groups := ["", "*"]
	resources := ["configmaps", "*"]
	subjectVector := input[_]
	role := subjectVector.relatedObjects[i]
	rolebinding := subjectVector.relatedObjects[j]
	endswith(role.kind, "Role")
	endswith(rolebinding.kind, "Binding")

	rule := role.rules[p]
	subject := rolebinding.subjects[k]
	is_same_subjects(subjectVector, subject, rolebinding)
	grants_access_to_kube_system(rolebinding)

	rule_path := sprintf("relatedObjects[%d].rules[%d]", [i, p])

	verb_path := [sprintf("%s.verbs[%d]", [rule_path, l]) | verb = rule.verbs[l]; verb in verbs]
	count(verb_path) > 0

	api_groups_path := [sprintf("%s.apiGroups[%d]", [rule_path, a]) | apiGroup = rule.apiGroups[a]; apiGroup in api_groups]
	count(api_groups_path) > 0

	"coredns" in rule.resourceNames
	resources_path := [sprintf("%s.resources[%d]", [rule_path, l]) | resource = rule.resources[l]; resource in resources]
	count(resources_path) > 0

	path := array.concat(resources_path, verb_path)
	path2 := array.concat(path, api_groups_path)
	finalpath := array.concat(path2, [
		sprintf("relatedObjects[%d].subjects[%d]", [j, k]),
		sprintf("relatedObjects[%d].roleRef.name", [j]),
	])
	msga := {
		"alertMessage": sprintf("Subject: %s-%s can modify 'coredns' configmap", [subjectVector.kind, subjectVector.name]),
		"alertScore": 3,
		"reviewPaths": finalpath,
		"failedPaths": finalpath,
		"packagename": "armo_builtins",
		"alertObject": {
			"k8sApiObjects": [],
			"externalObjects": subjectVector,
		},
	}
}

# The 'coredns' configmap is in kube-system, and a RoleBinding grants access
# only in its own namespace, also when it references a ClusterRole
grants_access_to_kube_system(rolebinding) if rolebinding.kind == "ClusterRoleBinding"

grants_access_to_kube_system(rolebinding) if {
	rolebinding.kind == "RoleBinding"
	rolebinding.metadata.namespace == "kube-system"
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
	subjectVector.name == subject.name
	subjectVector.apiGroup == subject.apiGroup
}

# A RoleBinding can leave out the namespace of a ServiceAccount subject,
# which Kubernetes then resolves to the RoleBinding's own namespace
# ("default" for a RoleBinding manifest without one, as in yaml scans)
subject_namespace(subject, _) := subject.namespace

subject_namespace(subject, rolebinding) := object.get(rolebinding.metadata, "namespace", "default") if {
	subject.kind == "ServiceAccount"
	not subject.namespace
	rolebinding.kind == "RoleBinding"
}
