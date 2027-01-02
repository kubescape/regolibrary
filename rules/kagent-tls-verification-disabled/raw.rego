# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	obj := input[_]
	obj.apiVersion == "api.kagent.dev/v1alpha3"
	obj.kind in {"ModelConfig", "RemoteMCPServer"}
	obj.spec.tls.disableVerify == true

	msga := {
		"alertMessage": sprintf("%v '%v' disables TLS certificate verification at spec.tls.disableVerify", [obj.kind, obj.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": ["spec.tls.disableVerify"],
		"reviewPaths": ["spec.tls.disableVerify"],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [obj]},
	}
}
