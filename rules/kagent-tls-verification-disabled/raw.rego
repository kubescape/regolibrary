# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	obj := input[_]
	obj.apiVersion == "api.kagent.dev/v1alpha3"
	obj.kind in {"ModelConfig", "RemoteMCPServer"}
	obj.spec.tls.disableVerify == true

	path := "spec.tls.disableVerify"
	msga := {
		"alertMessage": sprintf("%v '%v' disables TLS certificate verification at %v", [obj.kind, obj.metadata.name, path]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [path],
		"reviewPaths": [path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [obj]},
	}
}
