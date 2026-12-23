# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	workload_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job", "Pod", "CronJob"}
	workload := input[_]
	workload_kinds[workload.kind]

	networkpolicies := [networkpolicy | networkpolicy = input[_]; is_network_policy(networkpolicy)]
	not connected_to_any_network_policy(workload, networkpolicies)

	msga := {
		"alertMessage": sprintf("%v: no networkpolicy configured in labels", [workload.metadata.name]),
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [workload]},
	}
}

# Helper function to identify all network policy types
is_network_policy(policy) if {
	policy.kind == "NetworkPolicy"
}

is_network_policy(policy) if {
	policy.kind == "CiliumNetworkPolicy"
}

is_network_policy(policy) if {
	policy.kind == "CiliumClusterwideNetworkPolicy"
}

# Returns the list of CiliumNetworkPolicySpec entries, unifying the
# `spec:` (single) and `specs:` (list) forms documented for CNP/CCNP CRDs.
# Either field may be present; both is also legal in Cilium.
cilium_policy_specs(policy) := specs if {
	from_spec := [s | s := policy.spec]
	from_specs := object.get(policy, "specs", [])
	specs := array.concat(from_spec, from_specs)
}

connected_to_any_network_policy(workload, networkpolicies) if {
	connected_to_network_policy(workload, networkpolicies[_])
}

# --- Cilium endpointSelector match (shared across pod/workload/cronjob) ---

# Cilium matches an endpointSelector against endpoint identity labels, which
# include the reserved key io.kubernetes.pod.namespace (derived from the pod's
# namespace, never present in pod.metadata.labels). Add both its key forms.
cilium_identity_labels(namespaced_metadata, template_metadata) := labels if {
	namespace := object.get(namespaced_metadata, "namespace", "default")
	labels := object.union(object.get(template_metadata, "labels", {}), {
		"io.kubernetes.pod.namespace": namespace,
		"k8s:io.kubernetes.pod.namespace": namespace,
	})
}

# matchLabels with keys: every key on the selector must equal the corresponding label.
cilium_endpoint_selector_matches(spec, labels) if {
	count(spec.endpointSelector.matchLabels) > 0
	count({x | spec.endpointSelector.matchLabels[x] == labels[x]}) == count(spec.endpointSelector.matchLabels)
}

# Selects-all: covers `endpointSelector: {}` and `endpointSelector: { matchLabels: {} }`.
# A non-empty matchExpressions makes the selector selective, NOT match-all
# (per Kubernetes LabelSelector: matchLabels AND matchExpressions must both match).
cilium_endpoint_selector_matches(spec, _) if {
	count(object.get(spec.endpointSelector, "matchLabels", {})) == 0
	count(object.get(spec.endpointSelector, "matchExpressions", [])) == 0
}

# --- Workload connection checks (Deployment, ReplicaSet, DaemonSet, StatefulSet, Job) ---

# Standard NetworkPolicy with podSelector (with labels)
connected_to_network_policy(wl, networkpolicy) if {
	workload_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	workload_kinds[wl.kind]
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "NetworkPolicy"
	count(networkpolicy.spec.podSelector) > 0
	label_selector_matches(networkpolicy.spec.podSelector, object.get(wl, ["spec", "template", "metadata", "labels"], {}))
}

# CiliumNetworkPolicy
connected_to_network_policy(wl, networkpolicy) if {
	workload_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	workload_kinds[wl.kind]
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "CiliumNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, wl.spec.template.metadata))
}

# CiliumClusterwideNetworkPolicy (no namespace check)
connected_to_network_policy(wl, networkpolicy) if {
	workload_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	workload_kinds[wl.kind]
	networkpolicy.kind == "CiliumClusterwideNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, wl.spec.template.metadata))
}

# --- Pod connection checks ---

# Standard NetworkPolicy with podSelector (with labels)
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "Pod"
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "NetworkPolicy"
	count(networkpolicy.spec.podSelector) > 0
	label_selector_matches(networkpolicy.spec.podSelector, object.get(wl, ["metadata", "labels"], {}))
}

# CiliumNetworkPolicy
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "Pod"
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "CiliumNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, wl.metadata))
}

# CiliumClusterwideNetworkPolicy (no namespace check)
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "Pod"
	networkpolicy.kind == "CiliumClusterwideNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, wl.metadata))
}

# --- CronJob connection checks ---

# Standard NetworkPolicy with podSelector (with labels)
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "CronJob"
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "NetworkPolicy"
	count(networkpolicy.spec.podSelector) > 0
	label_selector_matches(networkpolicy.spec.podSelector, object.get(wl, ["spec", "jobTemplate", "spec", "template", "metadata", "labels"], {}))
}

# CiliumNetworkPolicy
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "CronJob"
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "CiliumNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, wl.spec.jobTemplate.spec.template.metadata))
}

# CiliumClusterwideNetworkPolicy (no namespace check)
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "CronJob"
	networkpolicy.kind == "CiliumClusterwideNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, wl.spec.jobTemplate.spec.template.metadata))
}

# --- Empty selector for standard NetworkPolicy (selects all in namespace) ---

connected_to_network_policy(wl, networkpolicy) if {
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "NetworkPolicy"
	count(networkpolicy.spec.podSelector) == 0
}

label_selector_matches(selector, labels) if {
	not match_labels_mismatch(object.get(selector, "matchLabels", {}), labels)
	not match_expressions_mismatch(object.get(selector, "matchExpressions", []), labels)
}

match_labels_mismatch(match_labels, labels) if {
	match_labels[k]
	not labels[k] == match_labels[k]
}

match_expressions_mismatch(expressions, labels) if {
	expression := expressions[_]
	not expression_matches(expression, labels)
}

expression_matches(expression, labels) if {
	expression.operator == "In"
	label_value := labels[expression.key]
	label_value in object.get(expression, "values", [])
}

expression_matches(expression, labels) if {
	expression.operator == "NotIn"
	not labels[expression.key]
}

expression_matches(expression, labels) if {
	expression.operator == "NotIn"
	label_value := labels[expression.key]
	not label_value in object.get(expression, "values", [])
}

expression_matches(expression, labels) if {
	expression.operator == "Exists"
	labels[expression.key]
}

expression_matches(expression, labels) if {
	expression.operator == "DoesNotExist"
	not labels[expression.key]
}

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
