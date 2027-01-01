# regal ignore:directory-package-mismatch  
package armo_builtins

import rego.v1

# CIS 4.2.10 https://workbench.cisecurity.org/sections/1126668/recommendations/1838657

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not contains(command, "--config")

	res := array.concat(not_set_arguments(command), empty_arguments(command))
	count(res) != 0

	failed_args := extract_failed_object(res, "cliArg")

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": sprintf("%v should be set", [failed_args]),
		"alertScore": 2,
		"fixPaths": [],
		"failedPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": external_obj},
	}
}

# An empty flag takes precedence over the value in the config file
deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	contains(command, "--config")

	res := empty_arguments(command)
	count(res) != 0

	msga := {
		"alertMessage": sprintf("%v should be set", [extract_failed_object(res, "cliArg")]),
		"alertScore": 2,
		"fixPaths": [],
		"failedPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])},
	}
}

deny contains msga if {
	obj := input[_]
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	contains(command, "--config")

	res := not_set_arguments(command)
	count(res) == 2

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)

	propsResult := not_set_props(yamlConfig)
	count(propsResult) != 0

	failed_props := extract_failed_object(propsResult, "configProp")

	msga := {
		"alertMessage": sprintf("%v must be set", [failed_props]),
		"alertScore": 2,
		"failedPaths": [],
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

	contains(command, "--config")

	# only 1 argument is set via cli
	res := not_set_arguments(command)
	count(res) == 1

	# get yaml config equivalent
	not_set_prop := res[0].configProp

	failed_args := extract_failed_object(res, "cliArg")

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)

	not set_prop(yamlConfig, not_set_prop)

	msga := {
		"alertMessage": sprintf("%v should be set", [failed_args]),
		"alertScore": 2,
		"failedPaths": [],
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

## Host sensor failed to get config file content, or the content can't be decoded
deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	contains(command, "--config")
	count(not_set_arguments(command)) != 0

	not config_file_parses(obj)

	msga := {
		"alertMessage": "Failed to analyze config file",
		"alertScore": 2,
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

config_file_parses(obj) if yaml.is_valid(base64.decode(obj.data.configFile.content))

extract_failed_object(resultList, keyField) := failed_objects if {
	failed_objects_array = [mapped |
		singleResult := resultList[_]
		mapped := singleResult[keyField]
	]

	failed_objects = concat(", ", failed_objects_array)
}

not_set_arguments(cmd) := result if {
	wanted = [
		["--tls-cert-file", "tlsCertFile"],
		["--tls-private-key-file", "tlsPrivateKeyFile"],
	]

	result = [{
		"cliArg": wanted[i][0],
		"configProp": wanted[i][1],
	} |
		not flag_value(cmd, wanted[i][0])
	]
}

empty_arguments(cmd) := [{"cliArg": arg} |
	some arg in ["--tls-cert-file", "--tls-private-key-file"]
	flag_value(cmd, arg) == ""
]

not_set_props(yamlConfig) := result if {
	wanted = [
		["tlsCertFile", "--tls-cert-file"],
		["tlsPrivateKeyFile", "--tls-private-key-file"],
	]

	result = [{
		"cliArg": wanted[i][1],
		"configProp": wanted[i][0],
	} |
		not set_prop(yamlConfig, wanted[i][0])
	]
}

set_prop(yamlConfig, prop) := value if {
	value := yamlConfig[prop]
	not value in {"", null}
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
