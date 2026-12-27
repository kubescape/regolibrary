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

# GKE and the Azure Application Gateway controller also take the certificate from an annotation
has_tls(ingress) if {
	certificate_annotations := {
		"networking.gke.io/managed-certificates",
		"ingress.gcp.kubernetes.io/pre-shared-cert",
		"appgw.ingress.kubernetes.io/appgw-ssl-certificate",
	}
	annotation_is_set(ingress, certificate_annotations[_])
}

# Without listen-ports, the AWS Load Balancer Controller opens an HTTPS listener if there is a certificate-arn
has_tls(ingress) if {
	annotation_is_set(ingress, "alb.ingress.kubernetes.io/certificate-arn")
	not ingress.metadata.annotations["alb.ingress.kubernetes.io/listen-ports"]
}

# With listen-ports, one entry has to be HTTPS. It uses the certificate-arn or finds a certificate by the host name
has_tls(ingress) if {
	listeners := json.unmarshal(ingress.metadata.annotations["alb.ingress.kubernetes.io/listen-ports"])
	listeners[_].HTTPS
}

annotation_is_set(ingress, name) if {
	trim_space(ingress.metadata.annotations[name]) != ""
}
