# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# The rule reads the IngressClasses too, but only an Ingress can fail
deny contains msga if {
	ingress := input[_]
	ingress.kind == "Ingress"

	msga := {
		"alertMessage": sprintf("Ingress '%v'", [ingress.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [],
		"alertObject": {"k8sApiObjects": [ingress]},
	}
}
