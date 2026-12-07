# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.13 https://workbench.cisecurity.org/sections/1126668/recommendations/1838663

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine
	flags := command_flags(command)
	last_flag_index(flags)

	not has_strong_cipher_set_via_cli(flags)

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "Kubelet is not configured to only use strong cryptographic ciphers",
		"alertScore": 5,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": external_obj},
	}
}

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not last_flag_index(command_flags(command))
	contains(command, "--config")

	decodedConfigContent := base64.decode(obj.data.configFile.content)
	yamlConfig := yaml.unmarshal(decodedConfigContent)
	not has_strong_ciphers_in_config(yamlConfig)

	msga := {
		"alertMessage": "Kubelet is not configured to only use strong cryptographic ciphers",
		"alertScore": 5,
		"reviewPaths": ["TLSCipherSuites"],
		"failedPaths": ["TLSCipherSuites"],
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
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not last_flag_index(command_flags(command))
	not contains(command, "--config")

	external_obj := json.filter(obj, ["apiVersion", "data/cmdLine", "kind", "metadata"])

	msga := {
		"alertMessage": "Kubelet is not configured to only use strong cryptographic ciphers",
		"alertScore": 5,
		"reviewPaths": [],
		"failedPaths": [],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"externalObjects": external_obj},
	}
}

# The command line, split into arguments. Repeated spaces leave no empty ones.
command_flags(command) := [arg | some arg in split(command, " "); arg != ""]

# A repeated flag takes its value from the last occurrence on the command line,
# the same way pflag parses it. The command line takes precedence over the
# config file.
last_flag_index(flags) := max({i |
	some i, arg in flags
	split(arg, "=")[0] == "--tls-cipher-suites"
})

# The value of the last --tls-cipher-suites, given as
# --tls-cipher-suites=<list> or --tls-cipher-suites <list>.
flag_value(flags) := value if {
	flag := flags[last_flag_index(flags)]
	contains(flag, "=")
	value := substring(flag, count("--tls-cipher-suites="), -1)
} else := flags[last_flag_index(flags) + 1]

has_strong_cipher_set_via_cli(flags) if {
	value := flag_value(flags)
	value != ""
	ciphers := split(value, ",")
	count(ciphers) > 0
	every cipher in ciphers {
		is_strong_cipher(trim_space(cipher))
	}
}

has_strong_ciphers_in_config(yamlConfig) if {
	ciphers := yamlConfig.TLSCipherSuites
	is_array(ciphers)
	count(ciphers) > 0
	every cipher in ciphers {
		is_strong_cipher(cipher)
	}
}

is_strong_cipher(cipher) if {
	cipher in {
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_RSA_WITH_AES_128_GCM_SHA256",
	}
}

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
