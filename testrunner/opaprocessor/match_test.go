package opaprocessor

import (
	"testing"

	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
)

func TestFilterByMatch(t *testing.T) {
	object := func(apiVersion, kind string) map[string]interface{} {
		return map[string]interface{}{"apiVersion": apiVersion, "kind": kind}
	}
	pod := object("v1", "Pod")
	pvc := object("v1", "PersistentVolumeClaim")
	configMap := object("v1", "ConfigMap")
	deployment := object("apps/v1", "Deployment")
	policy := object("networking.k8s.io/v1", "NetworkPolicy")
	gateway := object("networking.istio.io/v1beta1", "Gateway")
	oldGateway := object("networking.istio.io/v1alpha3", "Gateway")
	kubelet := object("hostdata.kubescape.cloud/v1beta0", "KubeletInfo")
	scan := object("kubescape.io/v1", "ServiceScanResult")

	tests := []struct {
		name         string
		match        []reporthandling.RuleMatchObjects
		dynamicMatch []reporthandling.RuleMatchObjects
		objects      []map[string]interface{}
		want         []map[string]interface{}
	}{
		{
			name:    "kind",
			match:   []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod", "PersistentVolumeClaim"}}},
			objects: []map[string]interface{}{pod, pvc, configMap},
			want:    []map[string]interface{}{pod, pvc},
		},
		{
			name:    "group and version must both match",
			match:   []reporthandling.RuleMatchObjects{{APIGroups: []string{"apps"}, APIVersions: []string{"v1beta1"}, Resources: []string{"Deployment"}}},
			objects: []map[string]interface{}{deployment},
			want:    []map[string]interface{}{},
		},
		{
			name:    "wildcards",
			match:   []reporthandling.RuleMatchObjects{{APIGroups: []string{"*"}, APIVersions: []string{"*"}, Resources: []string{"*"}}},
			objects: []map[string]interface{}{pod, deployment},
			want:    []map[string]interface{}{pod, deployment},
		},
		{
			name:    "plural resource names",
			match:   []reporthandling.RuleMatchObjects{{APIGroups: []string{"networking.k8s.io", "networking.istio.io"}, APIVersions: []string{"v1", "v1beta1"}, Resources: []string{"networkpolicies", "Gateways"}}},
			objects: []map[string]interface{}{policy, gateway, oldGateway},
			want:    []map[string]interface{}{policy, gateway},
		},
		{
			name:    "irregular plural",
			match:   []reporthandling.RuleMatchObjects{{APIGroups: []string{"kubescape.io"}, APIVersions: []string{"v1"}, Resources: []string{"servicesscanresults"}}},
			objects: []map[string]interface{}{scan},
			want:    []map[string]interface{}{scan},
		},
		{
			name:         "dynamicMatch",
			match:        []reporthandling.RuleMatchObjects{{}},
			dynamicMatch: []reporthandling.RuleMatchObjects{{APIGroups: []string{"hostdata.kubescape.cloud"}, APIVersions: []string{"v1beta0"}, Resources: []string{"KubeletInfo"}}},
			objects:      []map[string]interface{}{kubelet, pod},
			want:         []map[string]interface{}{kubelet},
		},
		{
			name:         "dynamicMatch on another kind",
			dynamicMatch: []reporthandling.RuleMatchObjects{{APIGroups: []string{"hostdata.kubescape.cloud"}, APIVersions: []string{"v1beta0"}, Resources: []string{"KubeletConfiguration", "KubeletCommandLine"}}},
			objects:      []map[string]interface{}{kubelet},
			want:         []map[string]interface{}{},
		},
		{
			name:    "nil objects are kept",
			match:   []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}}},
			objects: []map[string]interface{}{nil, configMap},
			want:    []map[string]interface{}{nil},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rule := &reporthandling.PolicyRule{Match: tc.match, DynamicMatch: tc.dynamicMatch}
			assert.Equal(t, tc.want, filterByMatch(rule, tc.objects))
		})
	}
}

func TestPluralResource(t *testing.T) {
	for kind, want := range map[string]string{
		"Pod":                   "pods",
		"NetworkPolicy":         "networkpolicies",
		"Gateway":               "gateways",
		"Ingress":               "ingresses",
		"PersistentVolumeClaim": "persistentvolumeclaims",
		"ServiceScanResult":     "servicesscanresults",
	} {
		assert.Equal(t, want, pluralResource(kind), kind)
	}
}
