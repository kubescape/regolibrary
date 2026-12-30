# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 3.2.2 https://workbench.cisecurity.org/sections/1126657/recommendations/1838583

deny contains msga if {
	obj := input[_]
	is_api_server_info(obj)
	api_server_info := obj.data.APIServerInfo

	not contains(api_server_info.cmdLine, "--audit-policy-file")

	msga := {
		"alertMessage": "audit logs are not enabled",
		"alertScore": 5,
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"externalObjects": {
			"apiVersion": obj.apiVersion,
			"kind": obj.kind,
			"metadata": obj.metadata,
			"data": api_server_info.cmdLine,
		}},
	}
}

deny contains msga if {
	obj := input[_]
	is_api_server_info(obj)

	api_server_info := obj.data.APIServerInfo

	contains(api_server_info.cmdLine, "--audit-policy-file")

	rawPolicyFile := api_server_info.auditPolicyFile
	policyFile = yaml.unmarshal(base64.decode(rawPolicyFile.content))

	are_audit_file_rules_invalid(policyFile.rules)

	failed_obj := json.patch(policyFile, [{
		"op": "add",
		"path": "metadata",
		"value": {"name": sprintf("%s - Audit policy file", [obj.metadata.name])},
	}])

	msga := {
		"alertMessage": "audit policy rules do not cover key security areas or audit levels are invalid",
		"alertScore": 5,
		"packagename": "armo_builtins",
		"failedPaths": [],
		"fixPaths": [],
		"alertObject": {"externalObjects": failed_obj},
	}
}

# Secrets, ConfigMaps and TokenReviews hold sensitive data, so only their metadata may be logged.
# The other resources can use any level except None.
are_audit_file_rules_invalid(rules) if {
	some target in [
		{"group": "", "resource": "secrets", "sensitive": true},
		{"group": "", "resource": "configmaps", "sensitive": true},
		{"group": "authentication.k8s.io", "resource": "tokenreviews", "sensitive": true},
		{"group": "", "resource": "pods", "sensitive": false},
		{"group": "apps", "resource": "deployments", "sensitive": false},
		{"group": "", "resource": "pods/exec", "sensitive": false},
		{"group": "", "resource": "pods/portforward", "sensitive": false},
		{"group": "", "resource": "pods/proxy", "sensitive": false},
		{"group": "", "resource": "services/proxy", "sensitive": false},
	]
	is_audit_level_invalid(rules, target)
}

# The API server uses the first rule that matches a request. The default rule of a resource is
# the first one that matches every request for it. Without a default rule the level is None.
is_audit_level_invalid(rules, target) if {
	not has_valid_default_level(rules, target)
}

# Rules before it can still set another level for some of the requests.
is_audit_level_invalid(rules, target) if {
	some i, rule in rules
	matches_resource(rule, target)
	not is_level_valid(rule.level, target)
	not is_exempt(rule)
	not is_shadowed(rules, i, target)
}

has_valid_default_level(rules, target) if {
	default_rule := min({i |
		some i, rule in rules
		covers(rule, {}, target)
	})
	is_level_valid(rules[default_rule].level, target)
}

is_level_valid("Metadata", _)

is_level_valid(level, target) if {
	not target.sensitive
	level in {"Request", "RequestResponse"}
}

# A policy may skip the requests of specific users, for example noisy system components.
is_exempt(rule) if {
	rule.level == "None"
	count(list(rule, "users")) > 0
}

# The request body of a deletecollection holds delete options, not the objects.
is_exempt(rule) if {
	rule.level == "Request"
	count(list(rule, "verbs")) > 0
	every verb in rule.verbs {
		verb == "deletecollection"
	}
}

# An earlier rule already matches every request that this rule matches.
is_shadowed(rules, i, target) if {
	some j, earlier in rules
	j < i
	covers(earlier, rules[i], target)
}

# Every request for the resource that matches the rule also matches the earlier one.
# The empty rule {} stands for all requests.
covers(earlier, rule, target) if {
	matches_resource(earlier, target)
	not is_limited_by_name(earlier, target)
	every field in ["users", "userGroups", "verbs"] {
		includes(list(earlier, field), list(rule, field))
	}
	includes(namespaces(earlier, target), namespaces(rule, target))
}

# An empty list matches everything.
includes([], _)

includes(earlier_values, values) if {
	count(values) > 0
	every value in values {
		value in earlier_values
	}
}

# resourceNames only limits its own entry, so one matching entry without it covers all names.
is_limited_by_name(rule, target) if {
	entries := matching_entries(rule, target)
	count(entries) > 0
	every entry in entries {
		count(list(entry, "resourceNames")) > 0
	}
}

# TokenReviews are cluster-scoped. Their requests have the namespace "", so a rule that
# matches them is not limited by namespace.
namespaces(_, target) := [] if target.resource == "tokenreviews"

namespaces(rule, target) := list(rule, "namespaces") if target.resource != "tokenreviews"

# A rule without resources matches all of them, unless it is only for non-resource URLs.
matches_resource(rule, target) if {
	count(list(rule, "resources")) == 0
	count(list(rule, "nonResourceURLs")) == 0
	matches_scope(rule, target)
}

matches_resource(rule, target) if {
	count(matching_entries(rule, target)) > 0
	matches_scope(rule, target)
}

matches_scope(_, target) if target.resource != "tokenreviews"

matches_scope(rule, _) if includes(list(rule, "namespaces"), [""])

matching_entries(rule, target) := [entry |
	some entry in list(rule, "resources")
	entry_group(entry) in {target.group, "*"}
	matches_name(list(entry, "resources"), target.resource)
]

# A missing or null group is the core group.
entry_group(entry) := entry.group if {
	entry.group != null
} else := ""

# No names means every resource of the group.
matches_name([], _)

matches_name(names, resource) if {
	some name in names
	name in {"*", resource}
}

# "pods/*" matches pods and its subresources, "*/proxy" matches that subresource everywhere.
matches_name(names, resource) if {
	parts := split(resource, "/")
	sprintf("%s/*", [parts[0]]) in names
}

matches_name(names, resource) if {
	parts := split(resource, "/")
	sprintf("*/%s", [parts[1]]) in names
}

# A missing or null field is an empty list.
list(obj, field) := obj[field] if {
	is_array(obj[field])
} else := []

is_api_server_info(obj) if {
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
	obj.kind == "ControlPlaneInfo"
}
