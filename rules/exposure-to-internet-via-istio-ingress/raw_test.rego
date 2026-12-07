# regal ignore:directory-package-mismatch
package armo_builtins_test

import data.armo_builtins
import rego.v1

test_normalize_destination if {
	armo_builtins.get_fqsn("frontend", "api") == "api.frontend.svc.cluster.local"
	armo_builtins.get_fqsn("frontend", "api.backend.svc.cluster.local") == "api.backend.svc.cluster.local"
	armo_builtins.get_fqsn("frontend", "api.backend") == "api.backend"
}

test_custom_cluster_domain if {
	armo_builtins.get_fqsn("backend", "api") == "api.backend.svc.corp.internal" with data.postureControlInputs as {"clusterDomain": ["corp.internal"]}
	armo_builtins.service_hostname("backend", "api") == "api.backend.svc.corp.internal" with data.postureControlInputs as {"clusterDomain": ["corp.internal"]}
}
