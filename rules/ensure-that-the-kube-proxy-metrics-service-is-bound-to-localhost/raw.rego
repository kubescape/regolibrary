# regal ignore:directory-package-mismatch 
package armo_builtins

import rego.v1

# CIS 4.3.1 - Ensure that the kube-proxy metrics service is bound to localhost
#
# When metricsBindAddress is unset or empty, kube-proxy uses 127.0.0.1:10249, or [::1]:10249
# if bindAddress is IPv6. kubeadm writes metricsBindAddress: "". So only an explicit address
# can expose the metrics.
# https://kubernetes.io/docs/reference/config-api/kube-proxy-config.v1alpha1/

# Deny if metricsBindAddress is set to an address that is not loopback
deny contains msga if {
	configmap := input[_]
	is_kube_proxy_configmap(configmap)

	config_data := get_config_data(configmap)
	config := yaml.unmarshal(config_data)

	metrics_address := config.metricsBindAddress
	is_string(metrics_address)
	metrics_address != ""
	not is_loopback(metrics_address)

	msga := {
		"alertMessage": sprintf("kube-proxy metrics service is bound to %s instead of localhost", [metrics_address]),
		"alertScore": 7,
		"failedPaths": ["data"],
		"reviewPaths": ["data"],
		"fixPaths": [],
		"packagename": "armo_builtins",
		"alertObject": {"k8sApiObjects": [configmap]},
	}
}

# Helper: Check if the address is on loopback, with or without a port. Kubescape doesn't
# allow the net.* builtins in rules, so this can't use net.cidr_contains.
is_loopback(address) if regex.match(`^(127(\.\d+){3}|localhost)(:\d+)?$`, address)

is_loopback(address) if {
	startswith(address, "[")
	regex.match(`^\[[^\]]+\]:\d+$`, address)
	host := trim_prefix(split(address, "]")[0], "[")
	is_ipv6_loopback(host)
}

is_loopback(address) if {
	not startswith(address, "[")
	is_ipv6_loopback(address)
}

# Equivalent IPv6 loopback representations: compressed (::1), expanded
# (0:0:0:0:0:0:0:1), leading-zero variants and mixed compression positions.
is_ipv6_loopback(host) if regex.match(`^(?:(?:0{1,4}:){7}0{0,3}1|::(?:0{1,4}:){0,6}0{0,3}1|(?:0{1,4}:){1}:(?:0{1,4}:){0,5}0{0,3}1|(?:0{1,4}:){2}:(?:0{1,4}:){0,4}0{0,3}1|(?:0{1,4}:){3}:(?:0{1,4}:){0,3}0{0,3}1|(?:0{1,4}:){4}:(?:0{1,4}:){0,2}0{0,3}1|(?:0{1,4}:){5}:(?:0{1,4}:){0,1}0{0,3}1|(?:0{1,4}:){6}:0{0,3}1)$`, host)

# Helper: Check if this is the kube-proxy ConfigMap
is_kube_proxy_configmap(configmap) if {
	configmap.kind == "ConfigMap"
	configmap.metadata.name == "kube-proxy"
	configmap.metadata.namespace == "kube-system"
}

# Helper: Get config data from ConfigMap (try different field names)
get_config_data(configmap) := value if {
	value := object.get(configmap.data, "config.conf", "")
	value != ""
}

get_config_data(configmap) := value if {
	not configmap.data["config.conf"]
	value := object.get(configmap.data, "kubeconfig.conf", "")
	value != ""
}

get_config_data(configmap) := value if {
	not configmap.data["config.conf"]
	not configmap.data["kubeconfig.conf"]
	value := object.get(configmap.data, "config", "")
	value != ""
}
