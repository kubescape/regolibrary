# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# Fails if no 3rd party security admission covers the namespace and it does not have relevant labels
deny contains msga if {
	namespace := input[_]
	namespace.kind == "Namespace"
	not has_external_policy_control(namespace)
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
has_external_policy_control(namespace) if {
	admissionwebhook := input[_]
	admissionwebhook.kind == "ValidatingWebhookConfiguration"
	webhook := admissionwebhook.webhooks[_]
	selector_matches(object.get(webhook, "namespaceSelector", {}), namespace_labels(namespace))

	# A selector that needs a label on the pod lets every pod without it through.
	selector_matches(object.get(webhook, "objectSelector", {}), {})
	rule := webhook.rules[_]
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

# The API server sets this label on every namespace, but manifests often leave it out.
namespace_labels(namespace) := object.union(
	{key: value | some key, value in namespace.metadata.labels},
	{"kubernetes.io/metadata.name": namespace.metadata.name},
)

# Every matchLabels entry and every matchExpressions requirement must match, so
# an empty selector matches every namespace.
selector_matches(selector, labels) if {
	not match_labels_mismatch(object.get(selector, "matchLabels", {}), labels)
	not match_expressions_mismatch(object.get(selector, "matchExpressions", []), labels)
}

match_labels_mismatch(match_labels, labels) if {
	some key, value in match_labels
	not labels[key] == value
}

match_expressions_mismatch(expressions, labels) if {
	some expression in expressions
	not expression_matches(expression, labels)
}

expression_matches(expression, labels) if {
	expression.operator == "In"
	labels[expression.key] in expression.values
}

expression_matches(expression, labels) if {
	expression.operator == "NotIn"
	not expression.key in object.keys(labels)
}

expression_matches(expression, labels) if {
	expression.operator == "NotIn"
	not labels[expression.key] in expression.values
}

expression_matches(expression, labels) if {
	expression.operator == "Exists"
	expression.key in object.keys(labels)
}

expression_matches(expression, labels) if {
	expression.operator == "DoesNotExist"
	not expression.key in object.keys(labels)
}
