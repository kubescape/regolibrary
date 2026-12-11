# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.1 https://workbench.cisecurity.org/sections/1126668/recommendations/1838638

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)
	command := obj.data.cmdLine

	flags := split(command, " ")
	i := last_flag_index(flags)
	flag_is_true(flags[i])

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "Anonymous requests is enabled.",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": external_obj},
	}
}

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)
	command := obj.data.cmdLine

	not last_flag_index(split(command, " "))
	contains(command, "--config")

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)
	yamlConfig.authentication.anonymous.enabled == true

	msga := {
		"alertMessage": "Anonymous requests is enabled.",
		"alertScore": 7,
		"reviewPaths": ["authentication.anonymous.enabled"],
		"failedPaths": ["authentication.anonymous.enabled"],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": {
			"apiVersion": obj.apiVersion,
			"kind": obj.kind,
			"metadata": obj.metadata,
			"data": {"configFile": {"content": decodedConfigContent}},
		}},
	}
}

## Host sensor failed to get config file content
deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not last_flag_index(split(command, " "))
	contains(command, "--config")

	not obj.data.configFile.content

	msga := {
		"alertMessage": "Failed to analyze config file",
		"alertScore": 7,
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": {
			"apiVersion": obj.apiVersion,
			"kind": obj.kind,
			"metadata": obj.metadata,
			"data": obj.data,
		}},
	}
}

# A repeated flag takes its value from the last occurrence on the command line,
# the same way pflag parses it. The kubelet normalizes "_" to "-" in flag names
# (WordSepNormalizeFunc), so --anonymous_auth is the same flag.
last_flag_index(flags) := max({i |
	some i, arg in flags
	split(arg, "=")[0] in {"--anonymous-auth", "--anonymous_auth"}
})

# A bare boolean flag means true, and pflag accepts every true spelling of strconv.ParseBool.
flag_is_true(flag) if {
	value := substring(flag, count("--anonymous-auth"), -1)
	value in {"", "=1", "=t", "=T", "=true", "=TRUE", "=True"}
}

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
