package opaprocessor

import (
	"strings"

	"github.com/kubescape/opa-utils/reporthandling"
)

// irregularResources lists custom resources whose plural name is not their kind
// plus "s", so the plural cannot be derived from the kind.
var irregularResources = map[string]string{
	"servicescanresult": "servicesscanresults",
}

// filterByMatch keeps only the fixture objects that the rule's match or
// dynamicMatch list selects. Kubescape builds a rule's input the same way
// (getKubernetesObjects in core/pkg/opaprocessor), so a rule that depends on a
// kind it does not match fails here instead of passing its tests and finding
// nothing in a real scan.
func filterByMatch(rule *reporthandling.PolicyRule, objects []map[string]interface{}) []map[string]interface{} {
	matches := append(append([]reporthandling.RuleMatchObjects{}, rule.Match...), rule.DynamicMatch...)
	kept := make([]map[string]interface{}, 0, len(objects))
	for _, object := range objects {
		// keep nil objects so GetInputRawResources still reports them
		if object == nil || objectMatched(matches, object) {
			kept = append(kept, object)
		}
	}
	return kept
}

func objectMatched(matches []reporthandling.RuleMatchObjects, object map[string]interface{}) bool {
	kind, _ := object["kind"].(string)
	apiVersion, _ := object["apiVersion"].(string)
	group, version := "", apiVersion
	if i := strings.LastIndex(apiVersion, "/"); i >= 0 {
		group, version = apiVersion[:i], apiVersion[i+1:]
	}
	for _, m := range matches {
		if !anyValue(m.APIGroups, group) || !anyValue(m.APIVersions, version) {
			continue
		}
		for _, resource := range m.Resources {
			if resource == "*" || strings.EqualFold(resource, kind) || strings.EqualFold(resource, pluralResource(kind)) {
				return true
			}
		}
	}
	return false
}

func anyValue(values []string, value string) bool {
	for _, v := range values {
		if v == "*" || v == value {
			return true
		}
	}
	return false
}

// pluralResource returns the lowercase resource name Kubernetes derives from a kind.
func pluralResource(kind string) string {
	k := strings.ToLower(kind)
	if r, ok := irregularResources[k]; ok {
		return r
	}
	switch {
	case len(k) > 1 && k[len(k)-1] == 'y' && !strings.ContainsRune("aeiou", rune(k[len(k)-2])):
		return k[:len(k)-1] + "ies"
	case strings.HasSuffix(k, "s"), strings.HasSuffix(k, "x"), strings.HasSuffix(k, "ch"):
		return k + "es"
	}
	return k + "s"
}
