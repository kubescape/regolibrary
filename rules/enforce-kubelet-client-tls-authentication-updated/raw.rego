# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.3 https://workbench.cisecurity.org/sections/1126668/recommendations/1838643

# --client-ca-file takes precedence over clientCAFile in the config file
deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	flag_value(obj.data.cmdLine, "--client-ca-file") == ""

	msga := {
		"alertMessage": "kubelet client TLS authentication is not enabled",
		"alertScore": 6,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])},
	}
}

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not flag_value(command, "--client-ca-file")
	contains(command, "--config")

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)
	not client_ca_file(yamlConfig)

	msga := {
		"alertMessage": "kubelet client TLS authentication is not enabled",
		"alertScore": 6,
		"reviewPaths": ["authentication.x509.clientCAFile"],
		"failedPaths": ["authentication.x509.clientCAFile"],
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

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not flag_value(command, "--client-ca-file")
	not contains(command, "--config")

	msga := {
		"alertMessage": "kubelet client TLS authentication is not enabled",
		"alertScore": 6,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": {
			"apiVersion": obj.apiVersion,
			"kind": obj.kind,
			"metadata": obj.metadata,
			"data": {"cmdLine": command},
		}},
	}
}

## Host sensor failed to get config file content
deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not flag_value(command, "--client-ca-file")
	contains(command, "--config")

	not obj.data.configFile.content

	msga := {
		"alertMessage": "Failed to analyze config file",
		"alertScore": 6,
		"reviewPaths": [],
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

client_ca_file(yamlConfig) := path if {
	path := yamlConfig.authentication.x509.clientCAFile
	not path in {"", null}
}

# The value of a flag, or "" if it is set without one. Undefined if it is not set.
# Like pflag, the last occurrence wins, and =value and a separate value both work.
# The kubelet reads underscores in a flag name as dashes (WordSepNormalizeFunc).
flag_value(command, name) := value if {
	args := split(command, " ")
	last := max({i |
		some i, arg in args
		replace(split(arg, "=")[0], "_", "-") == name
	})
	value := value_at(args, last)
}

# The host sensor drops empty arguments, so after an empty value comes the next flag.
value_at(args, i) := substring(args[i], indexof(args[i], "=") + 1, -1) if {
	contains(args[i], "=")
} else := args[i + 1] if {
	not startswith(args[i + 1], "-")
} else := ""

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
