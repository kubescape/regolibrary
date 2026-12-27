# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	policy := input[_]
	policy.kind == "NetworkPolicy"
	selector := object.get(policy.spec, "podSelector", {})
	selector_defined(selector)
	namespace := object.get(policy.metadata, "namespace", "default")

	not has_matching_workload(policy, namespace, input)

	msga := {
		"alertMessage": sprintf("NetworkPolicy '%v' podSelector matches no workloads in namespace '%v'", [policy.metadata.name, namespace]),
		"packagename": "armo_builtins",
		"failedPaths": ["spec.podSelector"],
		"reviewPaths": ["spec.podSelector"],
		"fixPaths": [],
		"alertScore": 4,
		"alertObject": {"k8sApiObjects": [policy]},
	}
}

has_matching_workload(policy, namespace, resources) if {
	selector := object.get(policy.spec, "podSelector", {})
	wl := resources[_]
	is_workload(wl)
	wl_namespace := object.get(wl.metadata, "namespace", "default")
	wl_namespace == namespace
	selector_matches_workload(selector, wl)
}

# selector_defined is required: an empty selector means "select all pods" and
# must never be flagged dangling, even in an empty namespace where
# has_matching_workload would otherwise find nothing.
selector_defined(selector) if {
	count(object.get(selector, "matchLabels", {})) > 0
}
selector_defined(selector) if {
	count(object.get(selector, "matchExpressions", [])) > 0
}

# Full LabelSelector semantics: matchLabels AND matchExpressions. Both empty
# would match everything, but selector_defined already excludes that case.
selector_matches(selector, labels) if {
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
	is_string(label_value)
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
	expression.key in object.keys(labels)
}
expression_matches(expression, labels) if {
	expression.operator == "DoesNotExist"
	not expression.key in object.keys(labels)
}

is_workload(wl) if {
	workload_kinds := {"Pod", "Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job", "CronJob", "ReplicationController"}
	workload_kinds[wl.kind]
}

pod_template_labels(wl) := labels if {
	wl.kind == "Pod"
	labels := object.get(wl.metadata, "labels", {})
}
pod_template_labels(wl) := labels if {
	controller_kinds := {"Deployment", "ReplicaSet", "DaemonSet", "StatefulSet", "Job", "ReplicationController"}
	controller_kinds[wl.kind]
	labels := object.get(wl, ["spec", "template", "metadata", "labels"], {})
}
pod_template_labels(wl) := labels if {
	wl.kind == "CronJob"
	labels := object.get(wl, ["spec", "jobTemplate", "spec", "template", "metadata", "labels"], {})
}

selector_matches_workload(selector, wl) if {
	not statefulset_identity_selector_for(wl, selector)
	selector_matches(selector, workload_pod_labels(wl))
}

selector_matches_workload(selector, wl) if {
	wl.kind == "StatefulSet"
	statefulset_identity_selector(selector)
	some ordinal in statefulset_candidate_ordinals(selector, wl)
	selector_matches(selector, statefulset_pod_labels(wl, ordinal))
}

# The Job controller adds name labels to created Pods unless manualSelector
# is set. Persisted Jobs already carry them in the pod template.
workload_pod_labels(wl) := job_pod_labels(wl) if {
	wl.kind == "Job"
} else := pod_template_labels(wl)

job_pod_labels(wl) := object.union(job_name_labels(wl), pod_template_labels(wl)) if {
	job_metadata_value(wl.metadata, "resourceVersion") == null
	not wl.spec.manualSelector == true
} else := pod_template_labels(wl)

job_metadata_value(metadata, key) := value if {
	value := metadata[key]
	value != ""
} else := null

job_name_labels(wl) := {
	"job-name": job_metadata_value(wl.metadata, "name"),
	"batch.kubernetes.io/job-name": job_metadata_value(wl.metadata, "name"),
	"controller-uid": null,
	"batch.kubernetes.io/controller-uid": null,
}

# The StatefulSet controller labels every Pod with its name and ordinal on top
# of the pod template labels. A selector may target one specific Pod with them.
is_statefulset_identity_label("statefulset.kubernetes.io/pod-name")

is_statefulset_identity_label("apps.kubernetes.io/pod-index")

statefulset_identity_selector(selector) if {
	match_labels := object.get(selector, "matchLabels", {})
	some key in object.keys(match_labels)
	is_statefulset_identity_label(key)
}

statefulset_identity_selector(selector) if {
	some expression in object.get(selector, "matchExpressions", [])
	is_statefulset_identity_label(expression.key)
}

statefulset_identity_selector_for(wl, selector) if {
	wl.kind == "StatefulSet"
	statefulset_identity_selector(selector)
}

# Values that directly constrain an identity label to a finite set.
match_label_identity_values(selector) := {[key, value] |
	some key, value in object.get(selector, "matchLabels", {})
	is_statefulset_identity_label(key)
}

match_expression_identity_values(selector) := {[expression.key, value] |
	some expression in object.get(selector, "matchExpressions", [])
	expression.operator == "In"
	is_statefulset_identity_label(expression.key)
	some value in object.get(expression, "values", [])
}

positive_identity_values(selector) := match_label_identity_values(selector) | match_expression_identity_values(selector)

statefulset_identity_value_ordinal(key, value, wl) := ordinal if {
	key == "statefulset.kubernetes.io/pod-name"
	ordinal := pod_name_ordinal(value, wl.metadata.name)
}

statefulset_identity_value_ordinal(key, value, _) := ordinal if {
	key == "apps.kubernetes.io/pod-index"
	ordinal := canonical_ordinal(value)
}

positive_statefulset_ordinals(selector, wl) := {ordinal |
	some pair in positive_identity_values(selector)
	ordinal := statefulset_identity_value_ordinal(pair[0], pair[1], wl)
	ordinal_in_statefulset_range(wl, ordinal)
}

# The only constraints without a finite set of allowed values are NotIn
# exclusions. Checking that many ordinals plus one is enough to find a match
# if one exists, without walking a large replica range.
notin_statefulset_ordinals(selector, wl) := {ordinal |
	some expression in object.get(selector, "matchExpressions", [])
	expression.operator == "NotIn"
	some value in object.get(expression, "values", [])
	ordinal := statefulset_identity_value_ordinal(expression.key, value, wl)
}

statefulset_candidate_ordinals(selector, wl) := ordinals if {
	count(positive_identity_values(selector)) > 0
	ordinals := positive_statefulset_ordinals(selector, wl)
}

statefulset_candidate_ordinals(selector, wl) := ordinals if {
	count(positive_identity_values(selector)) == 0
	replicas := statefulset_replicas(wl)
	replicas > 0
	start := statefulset_start(wl)
	excluded := notin_statefulset_ordinals(selector, wl)
	window := min_number(replicas, count(excluded) + 1)
	ordinals := numbers.range(start, (start + window) - 1)
}

min_number(a, b) := a if {
	a <= b
} else := b

pod_name_ordinal(name, set_name) := ordinal if {
	is_string(name)
	is_string(set_name)
	set_name != ""
	prefix := concat("", [set_name, "-"])
	startswith(name, prefix)
	ordinal := canonical_ordinal(trim_prefix(name, prefix))
}

# The controller formats ordinals with strconv.Itoa.
canonical_ordinal(value) := ordinal if {
	is_string(value)
	regex.match(`^(0|[1-9][0-9]*)$`, value)
	ordinal := to_number(value)
}

statefulset_replicas(wl) := replicas if {
	replicas := object.get(wl.spec, "replicas", 1)
	is_number(replicas)
} else := 1

statefulset_start(wl) := start if {
	ordinals := object.get(wl.spec, "ordinals", {})
	is_object(ordinals)
	start := object.get(ordinals, "start", 0)
	is_number(start)
} else := 0

ordinal_in_statefulset_range(wl, ordinal) if {
	is_number(ordinal)
	replicas := statefulset_replicas(wl)
	replicas > 0
	start := statefulset_start(wl)
	ordinal >= start
	ordinal < start + replicas
}

statefulset_pod_labels(wl, ordinal) := object.union(object.get(wl, ["spec", "template", "metadata", "labels"], {}), {
	"statefulset.kubernetes.io/pod-name": sprintf("%s-%d", [wl.metadata.name, ordinal]),
	"apps.kubernetes.io/pod-index": sprintf("%d", [ordinal]),
})
