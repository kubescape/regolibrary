# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# Helper to identify all network policy types
is_network_policy(obj) if {
	obj.kind == "NetworkPolicy"
}

is_network_policy(obj) if {
	obj.kind == "CiliumNetworkPolicy"
}

is_network_policy(obj) if {
	obj.kind == "CiliumClusterwideNetworkPolicy"
}

# Returns the list of CiliumNetworkPolicySpec entries, unifying the
# `spec:` (single) and `specs:` (list) forms documented for CNP/CCNP CRDs.
# Either field may be present; both is also legal in Cilium.
# An entry that does not isolate the pods it selects is left out. Another entry
# of the policy may select other pods.
cilium_policy_specs(policy) := specs if {
	from_spec := [s | s := policy.spec]
	from_specs := object.get(policy, "specs", [])
	specs := [s | some s in array.concat(from_spec, from_specs); cilium_isolates_pods(s)]
}

# Cilium rejects an entry without any rules.
cilium_isolates_pods(spec) if {
	some field in ["ingress", "ingressDeny", "egress", "egressDeny"]
	count(spec[field]) > 0
	some direction in ["ingress", "egress"]
	cilium_default_deny(spec, direction)
}

# Pods are in default deny for each direction that has allow or deny rules,
# unless enableDefaultDeny sets it for that direction.
cilium_default_deny(spec, direction) := enabled if {
	enabled := spec.enableDefaultDeny[direction]
	is_boolean(enabled)
} else if {
	some field in [direction, concat("", [direction, "Deny"])]
	count(spec[field]) > 0
}

# For pods
deny contains msga if {
	pods := [pod | pod = input[_]; pod.kind == "Pod"]
	networkpolicies := [networkpolicie | networkpolicie = input[_]; is_network_policy(networkpolicie)]
	pod := pods[_]
	network_policies_connected_to_pod := [networkpolicie | networkpolicie = networkpolicies[_]; pod_connected_to_network_policy(pod, networkpolicie)]
	count(network_policies_connected_to_pod) > 0
	goodPolicies := [goodpolicie | goodpolicie = network_policies_connected_to_pod[_]; is_ingerss_egress_policy(goodpolicie)]
	count(goodPolicies) < 1

	msga := {
		"alertMessage": sprintf("Pod: %v does not have ingress/egress defined", [pod.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# For pods
deny contains msga if {
	pods := [pod | pod = input[_]; pod.kind == "Pod"]
	networkpolicies := [networkpolicie | networkpolicie = input[_]; is_network_policy(networkpolicie)]
	pod := pods[_]
	network_policies_connected_to_pod := [networkpolicie | networkpolicie = networkpolicies[_]; pod_connected_to_network_policy(pod, networkpolicie)]
	count(network_policies_connected_to_pod) < 1

	msga := {
		"alertMessage": sprintf("Pod: %v does not have ingress/egress defined", [pod.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}

# For workloads
deny contains msga if {
	# Collected before the workloads, so once and not again for each of them.
	networkpolicies := [networkpolicie | networkpolicie = input[_]; is_network_policy(networkpolicie)]
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	network_policies_connected_to_pod := [networkpolicie | networkpolicie = networkpolicies[_]; wlConnectedToNetworkPolicy(wl, networkpolicie)]
	count(network_policies_connected_to_pod) > 0
	goodPolicies := [goodpolicie | goodpolicie = network_policies_connected_to_pod[_]; is_ingerss_egress_policy(goodpolicie)]
	count(goodPolicies) < 1

	msga := {
		"alertMessage": sprintf("%v: %v has Pods which don't have ingress/egress defined", [wl.kind, workload_name(wl)]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# For workloads
deny contains msga if {
	# Collected before the workloads, so once and not again for each of them.
	networkpolicies := [networkpolicie | networkpolicie = input[_]; is_network_policy(networkpolicie)]
	spec_template_spec_patterns := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	wl := input[_]
	spec_template_spec_patterns[wl.kind]
	network_policies_connected_to_pod := [networkpolicie | networkpolicie = networkpolicies[_]; wlConnectedToNetworkPolicy(wl, networkpolicie)]
	count(network_policies_connected_to_pod) < 1

	msga := {
		"alertMessage": sprintf("%v: %v has Pods which don't have ingress/egress defined", [wl.kind, workload_name(wl)]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# For Cronjobs
deny contains msga if {
	# Collected before the workloads, so once and not again for each of them.
	networkpolicies := [networkpolicie | networkpolicie = input[_]; is_network_policy(networkpolicie)]
	wl := input[_]
	wl.kind == "CronJob"
	network_policies_connected_to_pod := [networkpolicie | networkpolicie = networkpolicies[_]; cronjob_connected_to_network_policy(wl, networkpolicie)]
	count(network_policies_connected_to_pod) > 0
	goodPolicies := [goodpolicie | goodpolicie = network_policies_connected_to_pod[_]; is_ingerss_egress_policy(goodpolicie)]
	count(goodPolicies) < 1

	msga := {
		"alertMessage": sprintf("%v: %v has Pods which don't have ingress/egress defined", [wl.kind, workload_name(wl)]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# For Cronjobs
deny contains msga if {
	# Collected before the workloads, so once and not again for each of them.
	networkpolicies := [networkpolicie | networkpolicie = input[_]; is_network_policy(networkpolicie)]
	wl := input[_]
	wl.kind == "CronJob"
	network_policies_connected_to_pod := [networkpolicie | networkpolicie = networkpolicies[_]; cronjob_connected_to_network_policy(wl, networkpolicie)]
	count(network_policies_connected_to_pod) < 1

	msga := {
		"alertMessage": sprintf("%v: %v has Pods which don't have ingress/egress defined", [wl.kind, workload_name(wl)]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [wl]},
	}
}

# Before admission, a workload may only have a generateName prefix.
workload_name(wl) := name if {
	name := wl.metadata.name
	is_string(name)
	name != ""
} else := wl.metadata.generateName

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

# --- Cilium endpointSelector match (shared across pod/workload/cronjob) ---

# Cilium matches an endpointSelector against endpoint identity labels. They
# include the reserved key io.kubernetes.pod.namespace (derived from the pod's
# namespace, never present in pod.metadata.labels), and by default leave out the
# labels below.
cilium_identity_labels(namespaced_metadata, pod_labels) := object.union(
	{k: v | some k, v in pod_labels; not cilium_ignored_label(k)},
	{"io.kubernetes.pod.namespace": object.get(namespaced_metadata, "namespace", "default")},
)

# The start of the keys that Cilium ignores, see defaultLabelPrefixCfg in its
# pkg/labelsfilter. Keys such as app.kubernetes.io/name are not ignored.
cilium_ignored_label(key) if {
	some prefix in [
		`annotation`,
		`apps\.kubernetes\.io/pod-index`,
		`batch\.kubernetes\.io/controller-uid`,
		`batch\.kubernetes\.io/job-completion-index`,
		`.*beta\.kubernetes\.io`,
		`controller-revision-hash`,
		`controller-uid`,
		`etcd_node`,
		`io\.kubernetes`,
		`k8s\.io`,
		`kubernetes\.io`,
		`pod-template-generation`,
		`pod-template-hash`,
		`statefulset\.kubernetes\.io/pod-name`,
		`topology\.kubernetes\.io`,
	]
	regex.match(concat("", ["^", prefix]), key)
}

# A selector key can name the source of the label. Pod labels have the source
# "k8s", and "any", the default, matches every source.
cilium_label_key(key) := regex.replace(key, `^(k8s|any):`, "")

# Every matchLabels entry AND every matchExpressions requirement must match, so
# an empty selector matches all endpoints. The entries stay separate because
# two keys, such as app and k8s:app, can stand for the same label.
cilium_endpoint_selector_matches(spec, labels) if {
	selector := spec.endpointSelector
	is_object(selector)
	match_labels := [{"key": key, "operator": "In", "values": [value]} | some key, value in selector.matchLabels]
	match_expressions := [expression | some expression in selector.matchExpressions]

	# An expression without a valid key is not the same as no expression.
	every expression in match_expressions {
		is_string(expression.key)
	}
	expressions := [object.union(expression, {"key": cilium_label_key(expression.key)}) |
		some expression in array.concat(match_labels, match_expressions)
	]
	not match_expressions_mismatch(expressions, labels)
}

# --- NetworkPolicy podSelector match (shared across pod/workload/cronjob) ---

# An omitted or blank podSelector defaults to an empty one.
selects_all_pods(spec) if object.get(spec, "podSelector", {}) in {null, {}}

template_labels(spec) := {k: v | some k, v in spec.template.metadata.labels}

# Kubernetes treats empty metadata strings as unset on creation.
job_metadata_value(metadata, key) := value if {
	value := metadata[key]
	value != ""
} else := null

# Automatic Job selectors add both generations of labels to the Pod template.
# null means the key will exist but its value is assigned at creation time.
job_pod_labels(spec, job_metadata) := labels if {
	# Persisted Jobs already have the labels assigned by their API server.
	job_metadata_value(job_metadata, "resourceVersion") == null
	not spec.manualSelector == true
	name := job_metadata_value(job_metadata, "name")
	labels := object.union({
		"job-name": name,
		"batch.kubernetes.io/job-name": name,
		"controller-uid": null,
		"batch.kubernetes.io/controller-uid": null,
	}, template_labels(spec))
} else := template_labels(spec)

workload_pod_labels(wl) := job_pod_labels(wl.spec, wl.metadata) if {
	wl.kind == "Job"
} else := object.get(wl, ["spec", "template", "metadata", "labels"], {})

# Full Kubernetes LabelSelector semantics: every matchLabels entry AND every
# matchExpressions requirement must match.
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
	# An unknown generated value could be one of the excluded strings.
	is_string(label_value)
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

# --- Pod connection checks ---

# Standard NetworkPolicy with a non-empty podSelector
pod_connected_to_network_policy(pod, networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	is_same_namespace(networkpolicie.metadata, pod.metadata)
	count(networkpolicie.spec.podSelector) > 0
	label_selector_matches(networkpolicie.spec.podSelector, object.get(pod.metadata, "labels", {}))
}

# Standard NetworkPolicy with empty podSelector (selects all pods in namespace)
pod_connected_to_network_policy(pod, networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	is_same_namespace(networkpolicie.metadata, pod.metadata)
	selects_all_pods(networkpolicie.spec)
}

# CiliumNetworkPolicy: any spec (singular `spec:` or any entry of `specs:`) matches the pod
pod_connected_to_network_policy(pod, networkpolicie) if {
	networkpolicie.kind == "CiliumNetworkPolicy"
	is_same_namespace(networkpolicie.metadata, pod.metadata)
	spec := cilium_policy_specs(networkpolicie)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(pod.metadata, object.get(pod.metadata, "labels", {})))
}

# CiliumClusterwideNetworkPolicy: same, no namespace check
pod_connected_to_network_policy(pod, networkpolicie) if {
	networkpolicie.kind == "CiliumClusterwideNetworkPolicy"
	spec := cilium_policy_specs(networkpolicie)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(pod.metadata, object.get(pod.metadata, "labels", {})))
}

# --- Workload connection checks ---

# Standard NetworkPolicy with empty podSelector
wlConnectedToNetworkPolicy(wl, networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	is_same_namespace(wl.metadata, networkpolicie.metadata)
	selects_all_pods(networkpolicie.spec)
}

# Standard NetworkPolicy with a non-empty podSelector
wlConnectedToNetworkPolicy(wl, networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	is_same_namespace(wl.metadata, networkpolicie.metadata)
	count(networkpolicie.spec.podSelector) > 0
	label_selector_matches(networkpolicie.spec.podSelector, workload_pod_labels(wl))
}

# CiliumNetworkPolicy
wlConnectedToNetworkPolicy(wl, networkpolicie) if {
	networkpolicie.kind == "CiliumNetworkPolicy"
	is_same_namespace(wl.metadata, networkpolicie.metadata)
	spec := cilium_policy_specs(networkpolicie)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, workload_pod_labels(wl)))
}

# CiliumClusterwideNetworkPolicy
wlConnectedToNetworkPolicy(wl, networkpolicie) if {
	networkpolicie.kind == "CiliumClusterwideNetworkPolicy"
	spec := cilium_policy_specs(networkpolicie)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, workload_pod_labels(wl)))
}

# --- CronJob connection checks ---

# Standard NetworkPolicy with empty podSelector
cronjob_connected_to_network_policy(cj, networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	is_same_namespace(cj.metadata, networkpolicie.metadata)
	selects_all_pods(networkpolicie.spec)
}

# Standard NetworkPolicy with a non-empty podSelector
cronjob_connected_to_network_policy(cj, networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	is_same_namespace(cj.metadata, networkpolicie.metadata)
	count(networkpolicie.spec.podSelector) > 0
	# Each scheduled Job gets its own name and UID.
	label_selector_matches(networkpolicie.spec.podSelector, job_pod_labels(cj.spec.jobTemplate.spec, {}))
}

# CiliumNetworkPolicy
cronjob_connected_to_network_policy(cj, networkpolicie) if {
	networkpolicie.kind == "CiliumNetworkPolicy"
	is_same_namespace(cj.metadata, networkpolicie.metadata)
	spec := cilium_policy_specs(networkpolicie)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(cj.metadata, job_pod_labels(cj.spec.jobTemplate.spec, {})))
}

# CiliumClusterwideNetworkPolicy
cronjob_connected_to_network_policy(cj, networkpolicie) if {
	networkpolicie.kind == "CiliumClusterwideNetworkPolicy"
	spec := cilium_policy_specs(networkpolicie)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(cj.metadata, job_pod_labels(cj.spec.jobTemplate.spec, {})))
}

# --- Ingress/Egress policy checks ---

# Standard NetworkPolicy: check policyTypes
is_ingerss_egress_policy(networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	list_contains(networkpolicie.spec.policyTypes, "Ingress")
}

is_ingerss_egress_policy(networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	list_contains(networkpolicie.spec.policyTypes, "Egress")
}

# The API server defaults an omitted or empty policyTypes to ["Ingress"]
# (plus "Egress" when egress rules are set), so a manifest scanned before
# it reaches the cluster still isolates the selected pods for ingress.
is_ingerss_egress_policy(networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	count(object.get(networkpolicie.spec, "policyTypes", [])) == 0
}

# An explicit `policyTypes:` with no value (null) is treated like an omitted one.
is_ingerss_egress_policy(networkpolicie) if {
	networkpolicie.kind == "NetworkPolicy"
	networkpolicie.spec.policyTypes == null
}

# CiliumNetworkPolicy / CCNP have no `policyTypes`. See cilium_policy_specs for
# the entries that count.
is_ingerss_egress_policy(networkpolicie) if {
	networkpolicie.kind in {"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"}
	count(cilium_policy_specs(networkpolicie)) > 0
}

list_contains(list, element) if {
	some i
	list[i] == element
}
