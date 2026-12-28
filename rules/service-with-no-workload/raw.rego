# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

deny contains msga if {
	service := input[_]
	service.kind == "Service"
	service_type := object.get(service.spec, "type", "ClusterIP")
	service_type != "ExternalName"

	selector := object.get(service.spec, "selector", {})
	count(selector) > 0

	not has_matching_workload(service, input)

	msga := {
		"alertMessage": sprintf("Service '%v' selector matches no workloads in namespace '%v'", [service.metadata.name, service_namespace(service)]),
		"packagename": "armo_builtins",
		"failedPaths": ["spec.selector"],
		"reviewPaths": ["spec.selector"],
		"fixPaths": [],
		"alertScore": 3,
		"alertObject": {"k8sApiObjects": [service]},
	}
}

has_matching_workload(service, workloads) if {
	wl := workloads[_]
	is_workload(wl)
	same_namespace(service, wl)
	not statefulset_identity_selector_for(wl, service.spec.selector)
	labels_match(service.spec.selector, workload_pod_labels(wl))
}

has_matching_workload(service, workloads) if {
	statefulset_identity_selector(service.spec.selector)
	wl := workloads[_]
	is_workload(wl)
	same_namespace(service, wl)
	wl.kind == "StatefulSet"
	ordinal := statefulset_selector_ordinal(service.spec.selector, wl)
	labels_match(service.spec.selector, statefulset_pod_labels(wl, ordinal))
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

# The StatefulSet controller labels every Pod with its name and ordinal on top
# of the pod template labels. Either label can select one specific Pod.
is_statefulset_identity_label("statefulset.kubernetes.io/pod-name")

is_statefulset_identity_label("apps.kubernetes.io/pod-index")

statefulset_identity_selector(selector) if {
	some key in object.keys(selector)
	is_statefulset_identity_label(key)
}

statefulset_identity_selector_for(wl, selector) if {
	wl.kind == "StatefulSet"
	statefulset_identity_selector(selector)
}

statefulset_selector_ordinal(selector, wl) := ordinal if {
	"statefulset.kubernetes.io/pod-name" in object.keys(selector)
	ordinal := pod_name_ordinal(selector["statefulset.kubernetes.io/pod-name"], wl.metadata.name)
	optional_pod_index_matches(selector, ordinal)
	ordinal_in_statefulset_range(wl, ordinal)
}

statefulset_selector_ordinal(selector, wl) := ordinal if {
	not "statefulset.kubernetes.io/pod-name" in object.keys(selector)
	"apps.kubernetes.io/pod-index" in object.keys(selector)
	ordinal := canonical_ordinal(selector["apps.kubernetes.io/pod-index"])
	ordinal_in_statefulset_range(wl, ordinal)
}

optional_pod_index_matches(selector, ordinal) if {
	not "apps.kubernetes.io/pod-index" in object.keys(selector)
}

optional_pod_index_matches(selector, ordinal) if {
	"apps.kubernetes.io/pod-index" in object.keys(selector)
	canonical_ordinal(selector["apps.kubernetes.io/pod-index"]) == ordinal
}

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

labels_match(selector, labels) if {
	count(selector) > 0
	not selector_mismatch(selector, labels)
}

selector_mismatch(selector, labels) if {
	selector[k]
	not labels[k] == selector[k]
}

same_namespace(a, b) if {
	service_namespace(a) == workload_namespace(b)
}

service_namespace(svc) := object.get(svc.metadata, "namespace", "default")

workload_namespace(wl) := object.get(wl.metadata, "namespace", "default")
