# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

# CIS 4.2.13 https://workbench.cisecurity.org/sections/1126668/recommendations/1838663

deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine
	flags := command_flags(command)
	has_tls_cipher_flag(flags)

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

	not has_tls_cipher_flag(command_flags(command))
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

	not has_tls_cipher_flag(command_flags(command))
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

## Host sensor failed to get config file content, or the content cannot be parsed
deny contains msga if {
	some obj in input
	is_kubelet_info(obj)

	command := obj.data.cmdLine

	not has_tls_cipher_flag(command_flags(command))
	contains(command, "--config")

	not config_file_parses(obj)

	msga := {
		"alertMessage": "Failed to analyze config file",
		"alertScore": 5,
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

config_file_parses(obj) if {
	_ = yaml.unmarshal(base64.decode(obj.data.configFile.content))
}

# The command line, split into arguments. Repeated spaces leave no empty ones.
command_flags(command) := [arg | some arg in split(command, " "); arg != ""]

# Kubelet registers --tls-cipher-suites as a StringSlice, so pflag appends
# values across repeated occurrences rather than overwriting, and an empty
# occurrence adds none. The suites of all occurrences must be validated. The
# command line takes precedence over the config file.
# The kubelet reads underscores in a flag name as dashes (WordSepNormalizeFunc).
tls_cipher_flag_indices(flags) := [i |
	some i, arg in flags
	replace(split(arg, "=")[0], "_", "-") == "--tls-cipher-suites"
]

has_tls_cipher_flag(flags) if {
	count(tls_cipher_flag_indices(flags)) > 0
}

# The value of --tls-cipher-suites at index i, given as
# --tls-cipher-suites=<list> or --tls-cipher-suites <list>.
flag_value_at(flags, i) := value if {
	flag := flags[i]
	contains(flag, "=")
	value := substring(flag, count("--tls-cipher-suites="), -1)
} else := flags[i + 1]

has_strong_cipher_set_via_cli(flags) if {
	ciphers := [trim_space(cipher) |
		some i in tls_cipher_flag_indices(flags)
		value := flag_value_at(flags, i)
		value != ""
		some cipher in split(value, ",")
	]
	count(ciphers) > 0
	every cipher in ciphers {
		is_strong_cipher(cipher)
	}
}

config_cipher_suites(yamlConfig) := yamlConfig.tlsCipherSuites

config_cipher_suites(yamlConfig) := yamlConfig.TLSCipherSuites if {
	not "tlsCipherSuites" in object.keys(yamlConfig)
}

has_strong_ciphers_in_config(yamlConfig) if {
	ciphers := config_cipher_suites(yamlConfig)
	is_array(ciphers)
	count(ciphers) > 0
	every cipher in ciphers {
		is_strong_cipher(cipher)
	}
}

# The ChaCha20 suites have two names each: the one of Go's crypto/tls, with _SHA256,
# and the older one without it, which Kubernetes still accepts for the same suite.
is_strong_cipher(cipher) if {
	cipher in {
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_RSA_WITH_AES_128_GCM_SHA256",
	}
}

is_kubelet_info(obj) if {
	obj.kind == "KubeletInfo"
	obj.apiVersion == "hostdata.kubescape.cloud/v1beta0"
}
