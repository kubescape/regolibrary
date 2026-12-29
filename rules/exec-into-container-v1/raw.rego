# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# input: regoResponseVectorObject
# returns subjects that can exec into container

deny contains msga if {
	# "get" is enough if the feature gate AuthorizePodWebsocketUpgradeCreatePermission is missing
	# (before Kubernetes 1.35) or disabled: a WebSocket connection starts with a GET request.
	# The rule can't see the configuration of the API server.
	verbs := ["create", "get", "*"]
	api_groups := ["", "*"]
	# RBAC has no "pods/*" form: besides an exact match only "*" and
	# "*/<subresource>" are wildcards (ResourceMatches in
	# pkg/apis/rbac/v1/evaluation_helpers.go), so "pods/*" grants nothing
	resources := ["pods/exec", "*/exec", "*"]
	subjectVector := input[_]
	role := subjectVector.relatedObjects[i]
	rolebinding := subjectVector.relatedObjects[j]
	endswith(role.kind, "Role")
	endswith(rolebinding.kind, "Binding")

	rule := role.rules[p]

	subject := rolebinding.subjects[k]
	is_same_subjects(subjectVector, subject, rolebinding)

	rule_path := sprintf("relatedObjects[%d].rules[%d]", [i, p])

	verb_path := [sprintf("%s.verbs[%d]", [rule_path, l]) | verb = rule.verbs[l]; verb in verbs]
	count(verb_path) > 0

	api_groups_path := [sprintf("%s.apiGroups[%d]", [rule_path, a]) | apiGroup = rule.apiGroups[a]; apiGroup in api_groups]
	count(api_groups_path) > 0

	resources_path := [sprintf("%s.resources[%d]", [rule_path, l]) | resource = rule.resources[l]; resource in resources]
	count(resources_path) > 0

	path := array.concat(resources_path, verb_path)
	path2 := array.concat(path, api_groups_path)
	finalpath := array.concat(path2, [
		sprintf("relatedObjects[%d].subjects[%d]", [j, k]),
		sprintf("relatedObjects[%d].roleRef.name", [j]),
	])

	msga := {
		"alertMessage": sprintf("Subject: %s-%s can exec into containers%s", [subjectVector.kind, subjectVector.name, get_only_note(rule)]),
		"alertScore": 9,
		"packagename": "armo_builtins",
		"reviewPaths": finalpath,
		"failedPaths": finalpath,
		"fixPaths": [],
		"alertObject": {
			"k8sApiObjects": [],
			"externalObjects": subjectVector,
		},
	}
}

get_only_note(rule) := "" if {
	some verb in rule.verbs
	verb in ["create", "*"]
} else := ", unless the API server also requires the create verb (default since Kubernetes 1.35)"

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
