# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	# Collected before the workloads, so once and not again for each of them.
	networkpolicies := [networkpolicy | networkpolicy = input[_]; is_network_policy(networkpolicy)]

	workload_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job", "Pod", "CronJob"}
	workload := input[_]
	workload_kinds[workload.kind]
	not connected_to_any_network_policy(workload, networkpolicies)

	msga := {
		"alertMessage": sprintf("%v: no networkpolicy configured in labels", [workload_name(workload)]),
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [workload]},
	}
}

# Before admission, a workload may only have a generateName prefix.
workload_name(wl) := name if {
	name := wl.metadata.name
	is_string(name)
	name != ""
} else := wl.metadata.generateName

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

# --- Workload connection checks (Deployment, ReplicaSet, DaemonSet, StatefulSet, Job) ---

# Standard NetworkPolicy with podSelector (with labels)
connected_to_network_policy(wl, networkpolicy) if {
	workload_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	workload_kinds[wl.kind]
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "NetworkPolicy"
	count(networkpolicy.spec.podSelector) > 0
	label_selector_matches(networkpolicy.spec.podSelector, workload_pod_labels(wl))
}

# CiliumNetworkPolicy
connected_to_network_policy(wl, networkpolicy) if {
	workload_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	workload_kinds[wl.kind]
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "CiliumNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, workload_pod_labels(wl)))
}

# CiliumClusterwideNetworkPolicy (no namespace check)
connected_to_network_policy(wl, networkpolicy) if {
	workload_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job"}
	workload_kinds[wl.kind]
	networkpolicy.kind == "CiliumClusterwideNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, workload_pod_labels(wl)))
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
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, object.get(wl, ["metadata", "labels"], {})))
}

# CiliumClusterwideNetworkPolicy (no namespace check)
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "Pod"
	networkpolicy.kind == "CiliumClusterwideNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, object.get(wl, ["metadata", "labels"], {})))
}

# --- CronJob connection checks ---

# Standard NetworkPolicy with podSelector (with labels)
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "CronJob"
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "NetworkPolicy"
	count(networkpolicy.spec.podSelector) > 0
	# Each scheduled Job gets its own name and UID.
	label_selector_matches(networkpolicy.spec.podSelector, job_pod_labels(wl.spec.jobTemplate.spec, {}))
}

# CiliumNetworkPolicy
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "CronJob"
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "CiliumNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, job_pod_labels(wl.spec.jobTemplate.spec, {})))
}

# CiliumClusterwideNetworkPolicy (no namespace check)
connected_to_network_policy(wl, networkpolicy) if {
	wl.kind == "CronJob"
	networkpolicy.kind == "CiliumClusterwideNetworkPolicy"
	spec := cilium_policy_specs(networkpolicy)[_]
	cilium_endpoint_selector_matches(spec, cilium_identity_labels(wl.metadata, job_pod_labels(wl.spec.jobTemplate.spec, {})))
}

# --- Empty selector for standard NetworkPolicy (selects all in namespace) ---

connected_to_network_policy(wl, networkpolicy) if {
	is_same_namespace(networkpolicy.metadata, wl.metadata)
	networkpolicy.kind == "NetworkPolicy"
	# An omitted or blank podSelector defaults to an empty one.
	object.get(networkpolicy.spec, "podSelector", {}) in {null, {}}
}

# --- Labels of the generated pods ---

template_labels(spec) := {k: v | some k, v in spec.template.metadata.labels}

# Labels that a controller sets on its pods, also over a value from the template.
# null means the key will exist but its value is not known from the manifest.
generated_labels(kind) := object.get(
	{
		"DaemonSet": {"controller-revision-hash": null},
		"Deployment": {"pod-template-hash": null},
		"StatefulSet": {
			"apps.kubernetes.io/pod-index": null,
			"controller-revision-hash": null,
			"statefulset.kubernetes.io/pod-name": null,
		},
	},
	kind, {},
)

# The DaemonSet controller sets this label if the DaemonSet has the deprecated annotation, also over a
# value from the template. The API server can add the annotation, so a manifest without it leaves open
# if the label is set. A value from the template can stay or be replaced: only the key is certain.
# false means the key may be absent, so it matches neither Exists nor DoesNotExist.
daemonset_pod_labels(wl) := object.union(template_labels(wl.spec), {"pod-template-generation": null}) if {
	has_template_generation(wl)
} else := object.union(template_labels(wl.spec), {"pod-template-generation": false})

has_template_generation(wl) if {
	regex.match(`^[+-]?\d+$`, wl.metadata.annotations["deprecated.daemonset.template.generation"])
}

has_template_generation(wl) if "pod-template-generation" in object.keys(template_labels(wl.spec))

# Kubernetes treats empty metadata strings as unset on creation.
job_metadata_value(metadata, key) := value if {
	value := metadata[key]
	value != ""
} else := null

# Automatic Job selectors add both generations of labels to the Pod template.
job_name_labels(spec, job_metadata) := labels if {
	# Persisted Jobs already have the labels assigned by their API server.
	job_metadata_value(job_metadata, "resourceVersion") == null
	not spec.manualSelector == true
	name := job_metadata_value(job_metadata, "name")
	labels := {
		"job-name": name,
		"batch.kubernetes.io/job-name": name,
		"controller-uid": null,
		"batch.kubernetes.io/controller-uid": null,
	}
} else := {}

job_index_labels(spec) := {"batch.kubernetes.io/job-completion-index": null} if {
	spec.completionMode == "Indexed"
} else := {}

# The API server adds the name labels only if the template does not have them,
# but the Job controller always overwrites the index.
job_pod_labels(spec, job_metadata) := object.union_n([
	job_name_labels(spec, job_metadata),
	template_labels(spec),
	job_index_labels(spec),
])

workload_pod_labels(wl) := job_pod_labels(wl.spec, wl.metadata) if {
	wl.kind == "Job"
} else := object.union(daemonset_pod_labels(wl), generated_labels(wl.kind)) if {
	wl.kind == "DaemonSet"
} else := object.union(template_labels(wl.spec), generated_labels(wl.kind))

# --- Kubernetes LabelSelector match ---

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
	not expression.key in object.keys(labels)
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
	not expression.key in object.keys(labels)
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
