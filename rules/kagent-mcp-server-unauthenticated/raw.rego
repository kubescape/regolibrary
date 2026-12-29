# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# A RemoteMCPServer is authenticated when any one of these holds:
#   spec.tokenPassthrough is true, spec.actorJwt is set, spec.tokenExchange is
#   complete, or spec.headersFrom carries a credential header with a value.

_authenticated(server) if server.spec.tokenPassthrough == true

_authenticated(server) if is_object(server.spec.actorJwt)

# Kagent v1.1.1 and later: the gateway exchanges the agent's own token for one the
# MCP server accepts. tokenUrl and subjectActorJwt.audiences are both required.
_authenticated(server) if {
	is_string(server.spec.tokenExchange.tokenUrl)
	server.spec.tokenExchange.tokenUrl != ""
	is_array(server.spec.tokenExchange.subjectActorJwt.audiences)
	count(server.spec.tokenExchange.subjectActorJwt.audiences) > 0
}

_authenticated(server) if {
	some header in server.spec.headersFrom
	_credential_header_name(header.name)
	_header_has_value(header)
}

_credential_header_name(name) if lower(name) == "authorization"

_credential_header_name(name) if contains(lower(name), "api-key")

_credential_header_name(name) if contains(lower(name), "apikey")

_credential_header_name(name) if endswith(lower(name), "token")

_header_has_value(header) if {
	is_string(header.value)
	header.value != ""
}

_header_has_value(header) if is_object(header.valueFrom)

# Point the evidence at the header list when there is one, otherwise at the URL that
# is exposed without authentication. spec.url is required, so it always exists.
_review_path(server) := "spec.headersFrom" if is_array(server.spec.headersFrom)

else := "spec.url"

deny contains msga if {
	server := input[_]
	server.kind == "RemoteMCPServer"
	not _authenticated(server)

	path := _review_path(server)
	msga := {
		"alertMessage": sprintf("RemoteMCPServer '%v' declares no authentication for its MCP server", [server.metadata.name]),
		"packagename": "armo_builtins",
		"alertScore": 8,
		"failedPaths": [],
		"reviewPaths": [path],
		"fixPaths": [],
		"alertObject": {"k8sApiObjects": [server]},
	}
}
