# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# Providers that authenticate with an API key. The others use an ambient identity
# (Bedrock, Foundry, GeminiVertexAI, AnthropicVertexAI) or usually need no
# credential (Ollama), so a missing apiKeySecret is expected for them.
_uses_api_key(provider) if {
	provider in {"Anthropic", "AzureOpenAI", "Gemini", "Mistral", "OpenAI", "SAPAICore"}
}

# The CRD defaults spec.provider to OpenAI, so a manifest can omit it.
_provider(config) := object.get(config, ["spec", "provider"], "OpenAI")

_has_api_key_secret(config) if {
	is_string(config.spec.apiKeySecret)
	config.spec.apiKeySecret != ""
}

# Kagent rejects actorJwt and tokenExchange for SAPAICore, which needs its Secret.
_supports_workload_identity(config) if _provider(config) != "SAPAICore"

# The gateway authenticates with the agent's own workload identity.
_has_actor_jwt(config) if {
	_supports_workload_identity(config)
	is_object(config.spec.actorJwt)
}

# Kagent v1.1.1 and later: the gateway exchanges the agent's own token for a
# provider token. tokenUrl and subjectActorJwt.audiences are both required.
_has_token_exchange(config) if {
	_supports_workload_identity(config)
	is_string(config.spec.tokenExchange.tokenUrl)
	config.spec.tokenExchange.tokenUrl != ""
	is_array(config.spec.tokenExchange.subjectActorJwt.audiences)
	count(config.spec.tokenExchange.subjectActorJwt.audiences) > 0
}

# SAPAICore reads fixed keys from the Secret, so it takes no apiKeySecretKey.
_secret_fields("SAPAICore") := ["spec.apiKeySecret"]

_secret_fields(provider) := ["spec.apiKeySecret", "spec.apiKeySecretKey"] if provider != "SAPAICore"

_passthrough_path(obj) := "spec.tokenPassthrough" if {
	obj.kind == "ModelConfig"
	obj.spec.tokenPassthrough == true
}

_passthrough_path(obj) := "spec.modelConfigTemplate.auth.tokenPassthrough" if {
	obj.kind == "ModelProviderConfig"
	obj.spec.modelConfigTemplate.auth.tokenPassthrough == true
}

# The caller's token is forwarded to the model provider as its API key.
deny contains msga if {
	obj := input[_]
	obj.apiVersion == "api.kagent.dev/v1alpha3"
	path := _passthrough_path(obj)

	msga := {
		"alertMessage": sprintf("%v '%v' forwards the caller's token to the model provider", [obj.kind, obj.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 9,
		"failedPaths": [path],
		"reviewPaths": [path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [obj]},
	}
}

# An API-key provider is configured without any credential source.
deny contains msga if {
	config := input[_]
	config.apiVersion == "api.kagent.dev/v1alpha3"
	config.kind == "ModelConfig"
	provider := _provider(config)
	_uses_api_key(provider)
	not _has_api_key_secret(config)
	not _has_actor_jwt(config)
	not _has_token_exchange(config)
	not _passthrough_path(config)

	msga := {
		"alertMessage": sprintf("ModelConfig '%v' has no credential source for provider %v", [config.metadata.name, provider]),
		"packagename": "armo_builtins",
		"alertScore": 9,
		"failedPaths": [],
		"reviewPaths": [],
		"fixPaths": [{"path": path, "value": "YOUR_VALUE"} | some path in _secret_fields(provider)],
		"alertObject": {"k8sApiObjects": [config]},
	}
}
