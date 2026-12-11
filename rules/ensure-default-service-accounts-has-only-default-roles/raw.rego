# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# deny if a default ServiceAccount has rules bound to it that are not defaults.
deny contains msga if {
	spec_template_spec_patterns := {"RoleBinding", "ClusterRoleBinding"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]

	# Bootstrap bindings grant access to groups or named components. An
	# explicit grant to a default account still matters on a labeled binding.
	is_default_service_account(wl.subjects[i])

	msga := {
		"alertMessage": sprintf("%s: %v has for ServiceAccount 'default' rules bound to it that are not defaults", [wl.kind, wl.metadata.name]),
		"packagename": "armo_builtins",
		"deletePaths": [sprintf("subjects[%d]", [i])],
		"failedPaths": [sprintf("subjects[%d]", [i])],
		"fixPaths": [],
		"alertScore": 7,
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

is_default_service_account(subject) if {
	subject.kind == "ServiceAccount"
	subject.name == "default"
}

is_default_service_account(subject) if {
	subject.kind == "User"
	# The namespace in a ServiceAccount username is a DNS label (1–63 characters).
	regex.match(`^system:serviceaccount:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?:default$`, subject.name)
}
