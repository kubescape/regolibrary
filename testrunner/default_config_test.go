package testing

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Kubescape skips a control with actionRequired "configuration" only while every input of its
// rules is empty. C-0236 has nothing to verify against until the user adds a trusted key or
// identity, so a default in any of its other inputs makes it fail every image instead.
func TestImageSignatureControlIsSkippedUntilConfigured(t *testing.T) {
	readJSON := func(path string, v interface{}) {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, v))
	}

	var control struct {
		reporthandling.Control
		RulesNames []string `json:"rulesNames"`
	}
	readJSON("../controls/C-0236-verifyimagesignature.json", &control)
	require.NotEmpty(t, control.RulesNames)

	tests := []struct {
		name      string
		inputs    map[string][]string
		status    apis.ScanningStatus
		subStatus apis.ScanningSubStatus
	}{
		{name: "defaults", status: apis.StatusSkipped, subStatus: apis.SubStatusConfiguration},
		{name: "trusted key", inputs: map[string][]string{"trustedCosignPublicKeys": {"key"}}, status: apis.StatusFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var config armotypes.CustomerConfig
			readJSON("../default-config-inputs.json", &config)
			data := resources.RegoDependenciesData{PostureControlInputs: config.Settings.PostureControlInputs}
			for name, values := range tt.inputs {
				data.PostureControlInputs[name] = values
			}

			for _, ruleName := range control.RulesNames {
				var rule reporthandling.PolicyRule
				readJSON(filepath.Join("../rules", ruleName, "rule.metadata.json"), &rule)

				// Kubescape runs one of the rules, depending on its version.
				result := resourcesresults.ResourceAssociatedControl{
					ControlID: control.ControlID,
					ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
						Name:                  rule.Name,
						Status:                apis.StatusFailed,
						ControlConfigurations: data.GetFilteredPostureControlConfigInputs(rule.ControlConfigInputs),
					}},
				}
				result.SetStatus(control.Control)

				assert.Equal(t, tt.status, result.GetStatus(nil).Status(), rule.Name)
				assert.Equal(t, tt.subStatus, result.GetSubStatus(), rule.Name)
			}
		})
	}
}
