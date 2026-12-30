# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# Fails if no 3rd party security admission exists and namespace does not have relevant labels
deny contains msga if {
	not has_external_policy_control(input)
	namespace := input[_]
	namespace.kind == "Namespace"
	not admission_policy_enabled(namespace)
	fix_path = {"path": "metadata.labels[pod-security.kubernetes.io/enforce]", "value": "YOUR_VALUE"}

	msga := {
		"alertMessage": sprintf("Namespace: %v does not enable pod security admission", [namespace.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [fix_path],
		"alertObject": {"k8sApiObjects": [namespace]},
	}
}

# "privileged" allows every pod, and enforce-version does nothing without enforce
admission_policy_enabled(namespace) if {
	namespace.metadata.labels["pod-security.kubernetes.io/enforce"] in ["baseline", "restricted"]
}

# Mutating webhooks don't count: most of them, like sidecar injectors, only
# change pods, and policy engines use a validating webhook to reject them.
has_external_policy_control(inp) if {
	admissionwebhook := inp[_]
	admissionwebhook.kind == "ValidatingWebhookConfiguration"
	rule := admissionwebhook.webhooks[i].rules[j]
	rule.scope != "Cluster"
	receives_new_pods(rule)
}

# A webhook can only restrict pods if the API server sends it their creation.
# "pods/*" and "*/*" also match the pod itself, not only its subresources.
receives_new_pods(rule) if {
	some api_group in rule.apiGroups
	api_group in ["", "*"]
	some resource in rule.resources
	resource in ["pods", "pods/*", "*", "*/*"]
	some operation in rule.operations
	operation in ["CREATE", "*"]
}
