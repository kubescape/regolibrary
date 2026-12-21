# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# Check whether a URL or origin uses the unencrypted http:// scheme (RFC 3986
# schemes are case-insensitive, and most v1alpha3 fields admit uppercase HTTP://).
_is_plaintext_http(url) if {
	is_string(url)
	startswith(lower(url), "http://")
}

_modelconfig_url_paths := {
	"spec.openAI.baseUrl": ["openAI", "baseUrl"],
	"spec.anthropic.baseUrl": ["anthropic", "baseUrl"],
	"spec.gemini.baseUrl": ["gemini", "baseUrl"],
	"spec.mistral.baseUrl": ["mistral", "baseUrl"],
	"spec.azureOpenAI.azureEndpoint": ["azureOpenAI", "azureEndpoint"],
	"spec.foundry.endpoint": ["foundry", "endpoint"],
	"spec.sapAICore.baseUrl": ["sapAICore", "baseUrl"],
	"spec.sapAICore.authUrl": ["sapAICore", "authUrl"],
	"spec.ollama.host": ["ollama", "host"],
}

_plaintext_hits(obj) := {hit |
	obj.kind == "RemoteMCPServer"
	_is_plaintext_http(obj.spec.url)
	hit := {"path": "spec.url", "url": obj.spec.url}
} | {hit |
	obj.kind == "ModelProviderConfig"
	_is_plaintext_http(obj.spec.endpoint)
	hit := {"path": "spec.endpoint", "url": obj.spec.endpoint}
} | {hit |
	obj.kind == "ModelConfig"
	some path, keys in _modelconfig_url_paths
	url := obj.spec[keys[0]][keys[1]]
	_is_plaintext_http(url)
	hit := {"path": path, "url": url}
} | {hit |
	obj.kind == "EgressPolicy"
	some i, dest in obj.spec.destinations
	_is_plaintext_http(dest.origin)
	hit := {"path": sprintf("spec.destinations[%d].origin", [i]), "url": dest.origin}
}

deny contains msga if {
	obj := input[_]
	obj.apiVersion == "api.kagent.dev/v1alpha3"
	some hit in _plaintext_hits(obj)

	msga := {
		"alertMessage": sprintf("%v '%v' configures plaintext HTTP endpoint '%v' at %v", [obj.kind, obj.metadata.name, hit.url, hit.path]),
		"packagename": "armo_builtins",
		"alertScore": 7,
		"failedPaths": [hit.path],
		"reviewPaths": [hit.path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [obj]},
	}
}
