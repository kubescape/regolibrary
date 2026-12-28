# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# Checks if Ingress is connected to a service and a workload to expose something
deny contains msga if {
	ingress := input[_]
	ingress.kind == "Ingress"

	# Check if ingress has TLS enabled
	not has_tls(ingress)

	msga := {
		"alertMessage": sprintf("Ingress '%v' has not TLS definition", [ingress.metadata.name]),
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [{
			"path": "spec.tls",
			"value": "<your-tls-definition>",
		}],
		"alertScore": 7,
		"alertObject": {"k8sApiObjects": [ingress]},
	}
}

# An empty tls list configures no TLS, the same as leaving it out
has_tls(ingress) if {
	count(ingress.spec.tls) > 0
}

# The controllers of the cloud providers can take the certificate from an annotation instead. Other controllers ignore
# these annotations, so they only count if it is certain which controller handles the Ingress.
has_tls(ingress) if {
	class_annotation(ingress) in {"gce", "gce-internal", "gce-regional-external", "gce-multi-cluster"}
	annotation_is_set(ingress, "ingress.gcp.kubernetes.io/pre-shared-cert")
}

# The controller of the managed certificates skips all other GKE classes
has_tls(ingress) if {
	class_annotation(ingress) == "gce"
	annotation_is_set(ingress, "networking.gke.io/managed-certificates")
}

has_tls(ingress) if {
	is_appgw_ingress(ingress)
	annotation_is_set(ingress, "appgw.ingress.kubernetes.io/appgw-ssl-certificate")
}

# Without listen-ports, the AWS Load Balancer Controller opens an HTTPS listener if there is a certificate-arn
has_tls(ingress) if {
	is_alb_ingress(ingress)
	annotation_is_set(ingress, "alb.ingress.kubernetes.io/certificate-arn")
	not ingress.metadata.annotations["alb.ingress.kubernetes.io/listen-ports"]
}

# With listen-ports, one entry has to be HTTPS. It uses the certificate-arn or finds a certificate by the host name
has_tls(ingress) if {
	is_alb_ingress(ingress)
	listeners := json.unmarshal(ingress.metadata.annotations["alb.ingress.kubernetes.io/listen-ports"])
	is_array(listeners)
	listeners[_].HTTPS
}

annotation_is_set(ingress, name) if {
	trim_space(ingress.metadata.annotations[name]) != ""
}

is_appgw_ingress(ingress) if class_annotation(ingress) == "azure/application-gateway"

is_appgw_ingress(ingress) if ingress_class_controllers(ingress) == {"azure/application-gateway"}

is_alb_ingress(ingress) if class_annotation(ingress) == "alb"

# The AWS controller doesn't look at ingressClassName if the class annotation exists, not even if it is empty
is_alb_ingress(ingress) if {
	ingress_class_controllers(ingress) == {"ingress.k8s.aws/alb"}
	not ingress.metadata.annotations["kubernetes.io/ingress.class"] == ""
}

class_annotation(ingress) := object.get(ingress.metadata, ["annotations", "kubernetes.io/ingress.class"], "")

# An IngressClass can have any name, only its spec.controller tells which controller it belongs to. The set is empty if
# the IngressClass is not part of the input, and the class annotation wins over ingressClassName. GKE doesn't support
# ingressClassName. An Ingress without a class goes to the default controller of the cluster, which is not known here.
ingress_class_controllers(ingress) := {ingress_class.spec.controller |
	class_annotation(ingress) == ""
	ingress_class := input[_]
	ingress_class.kind == "IngressClass"
	ingress_class.metadata.name == ingress.spec.ingressClassName
}
