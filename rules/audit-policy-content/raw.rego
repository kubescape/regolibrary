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

is_audit_level_invalid(rules, target) if {
	not has_valid_default_level(rules, target)
}

is_audit_level_invalid(rules, target) if {
	some i, rule in rules
	is_narrowed(rule, target)
	is_checked_for(rule, target)
	not after_default_rule(rules, i, target)
	not is_level_valid(rule.level, target)
	not is_user_exemption(rule)
}

# The API server uses the first rule that matches a request. The default rule of a
# resource is the first one that matches every request for it.
default_rule_index(rules, target) := min({i |
	some i, rule in rules
	not is_narrowed(rule, target)
	matches_resource(rule, target)
})

# Without a default rule the level is None, so this is undefined and the policy fails.
has_valid_default_level(rules, target) if {
	is_level_valid(rules[default_rule_index(rules, target)].level, target)
}

after_default_rule(rules, i, target) if i > default_rule_index(rules, target)

is_level_valid("Metadata", _)

is_level_valid(level, target) if {
	not target.sensitive
	level in {"Request", "RequestResponse"}
}

# Rules that match only some of the requests for a resource
is_narrowed(rule, _) if {
	some field in ["users", "userGroups", "verbs"]
	count(rule[field]) > 0
}

# Requests for cluster-scoped resources have the namespace "".
is_narrowed(rule, target) if {
	count(rule.namespaces) > 0
	not is_cluster_scoped_rule(rule, target)
}

# resourceNames only limits its own entry, so one matching entry without it covers all requests.
is_narrowed(rule, target) if {
	entries := matching_entries(rule, target)
	count(entries) > 0
	every entry in entries {
		count(entry.resourceNames) > 0
	}
}

is_cluster_scoped_rule(rule, target) if {
	target.resource == "tokenreviews"
	"" in rule.namespaces
}

# A policy may skip the requests of specific users, for example noisy system components.
is_user_exemption(rule) if {
	rule.level == "None"
	count(rule.users) > 0
}

# Narrowed rules are checked when they name the resource, or match it without a limit on the users.
is_checked_for(rule, target) if names_resource(rule, target)

is_checked_for(rule, target) if {
	matches_resource(rule, target)
	count(object.get(rule, "users", [])) == 0
}

names_resource(rule, target) if {
	some entry in matching_entries(rule, target)
	target.resource in entry.resources
}

# A rule without resources matches all of them, unless it is only for non-resource URLs.
matches_resource(rule, _) if {
	count(object.get(rule, "resources", [])) == 0
	count(object.get(rule, "nonResourceURLs", [])) == 0
}

matches_resource(rule, target) if count(matching_entries(rule, target)) > 0

matching_entries(rule, target) := [entry |
	some entry in rule.resources
	entry_group(entry) in {target.group, "*"}
	matches_name(object.get(entry, "resources", []), target.resource)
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

is_api_server_info(obj) if {
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
	obj.kind == "ControlPlaneInfo"
}
