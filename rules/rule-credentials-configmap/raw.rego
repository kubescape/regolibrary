# regal ignore:directory-package-mismatch 
package armo_builtins

import rego.v1

# fails if config map has keys with suspicious name
deny contains msga if {
	sensitive_key_names := data.postureControlInputs.sensitiveKeyNames
	configmap := input[_]
	configmap.kind == "ConfigMap"

	# see default-config-inputs.json for list values
	key_name := sensitive_key_names[_]
	map_secret := configmap.data[map_key]
	map_secret != ""

	contains(lower(map_key), lower(key_name))

	# check that value or key weren't allowed by user
	not is_allowed_value(map_secret)
	not is_allowed_key_name(map_key)

	# a key-name hit alone is not enough when the value/key clearly identifies a reference
	not is_reference_for_generic_key_name(map_secret, map_key, key_name)

	path := sprintf("data['%v']", [map_key])

	msga := {
		"alertMessage": sprintf("this configmap has sensitive information: %v", [configmap.metadata.name]),
		"alertScore": 9,
		"deletePaths": [path],
		"failedPaths": [path],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"k8sApiObjects": [configmap]},
	}
}

# fails if config map has values with suspicious content - not base 64
deny contains msga if {
	# see default-config-inputs.json for list values
	sensitive_values := data.postureControlInputs.sensitiveValues
	value := sensitive_values[_]

	configmap := input[_]
	configmap.kind == "ConfigMap"
	map_secret := configmap.data[map_key]
	map_secret != ""

	regex.match(value, map_secret)

	# check that value or key weren't allowed by user
	not is_allowed_value(map_secret)
	not is_allowed_key_name(map_key)

	path := sprintf("data['%v']", [map_key])

	msga := {
		"alertMessage": sprintf("this configmap has sensitive information: %v", [configmap.metadata.name]),
		"alertScore": 9,
		"deletePaths": [path],
		"failedPaths": [path],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"k8sApiObjects": [configmap]},
	}
}

# fails if config map has values with suspicious content - base 64
deny contains msga if {
	# see default-config-inputs.json for list values
	sensitive_values := data.postureControlInputs.sensitiveValues
	value := sensitive_values[_]

	configmap := input[_]
	configmap.kind == "ConfigMap"
	map_secret := configmap.data[map_key]
	map_secret != ""

	decoded_secret := base64.decode(map_secret)

	regex.match(value, decoded_secret)

	# check that value or key weren't allowed by user
	not is_allowed_value(map_secret)
	not is_allowed_key_name(map_key)

	path := sprintf("data['%v']", [map_key])

	msga := {
		"alertMessage": sprintf("this configmap has sensitive information: %v", [configmap.metadata.name]),
		"alertScore": 9,
		"deletePaths": [path],
		"failedPaths": [path],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"k8sApiObjects": [configmap]},
	}
}

is_allowed_value(value) if {
	allow_val := data.postureControlInputs.sensitiveValuesAllowed[_]
	regex.match(allow_val, value)
}

is_allowed_key_name(key_name) if {
	allow_key := data.postureControlInputs.sensitiveKeyNamesAllowed[_]
	contains(lower(key_name), lower(allow_key))
}

# Generic sensitive names ("key"/"secret") often match config metadata. Suppress only when the key
# names a Kubernetes reference (a label, annotation or taint key) and the value is a qualified name.
# A qualified-name value under any other key (e.g. api-key: abc/def) is still reported: its shape
# alone does not prove that it is a reference rather than a credential.
is_reference_for_generic_key_name(map_secret, map_key, key_name) if {
	is_generic_sensitive_key_name(key_name)
	is_qualified_name(map_secret)
	is_reference_key(map_key)
}

is_reference_for_generic_key_name(map_secret, map_key, key_name) if {
	is_generic_sensitive_key_name(key_name)
	regex.match(`(?i)^(true|false)$`, map_secret)
	regex.match(`(?i)(^|[-_.])(enable|enabled|disable|disabled|sync|allow|deny|use)([-_.]|$)`, map_key)
}

is_reference_for_generic_key_name(_, map_key, key_name) if {
	is_generic_sensitive_key_name(key_name)
	regex.match(`(?i)(^|[-_.])secrets?[-_.](namespace|name)$`, map_key)
}

is_qualified_name(value) if {
	regex.match(`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*)/[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`, value)
}

# Keys whose value is another Kubernetes key, not a credential: label, annotation and taint keys.
# Require the reference word to start the key or follow a separator, not just end another word.
is_reference_key(key) if {
	regex.match(`(?i)(^|[-_.])(label|annotation|taint)[-_.]?key$`, key)
}

# Also accept a camelCase boundary, as in application.instanceLabelKey. Keep this boundary
# case-sensitive so names such as nonlabelkey and NonlabelKey do not become references.
is_reference_key(key) if {
	regex.match(`[a-z0-9](Label|Annotation|Taint)(?i:[-_.]?key)$`, key)
}

is_generic_sensitive_key_name(key_name) if lower(key_name) == "key"
is_generic_sensitive_key_name(key_name) if lower(key_name) == "secret"
