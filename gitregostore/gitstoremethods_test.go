package gitregostore

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	opapolicy "github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gs_tests(t *testing.T, gs *GitRegoStore) {
	index := 0

	t.Run("should retrieve DefaultConfigInput", func(t *testing.T) {
		t.Parallel()

		customerConfig, err := gs.GetDefaultConfigInputs()
		assert.NoError(t, err)
		assert.NotEmpty(t, customerConfig, "failed to get config inputs %v", err)
	})

	t.Run("should retrieve AttackTracks", func(t *testing.T) {
		t.Parallel()

		systemPostureExceptionPolicies, err := gs.GetSystemPostureExceptionPolicies()
		assert.NoError(t, err)
		assert.NotEmpty(t, systemPostureExceptionPolicies, "failed to get SystemPostureExceptionPolicies %v", err)
	})

	t.Run("should retrieve AttackTracks", func(t *testing.T) {
		t.Parallel()

		attachTrack, err := gs.GetAttackTracks()
		assert.NoError(t, err)
		assert.NotEmpty(t, attachTrack, "failed to get attack tracks %v", err)
	})

	t.Run("should retrieve framework by name", func(t *testing.T) {
		t.Parallel()

		frameworks := gs.GetOpaFrameworkListByControlID("C-0016")
		assert.NotEmpty(t, frameworks, "failed to get framework by control ID 'C-0016' %v", frameworks)
	})

	t.Run("should retrieve framework by name", func(t *testing.T) {
		t.Parallel()

		frameworks := gs.GetOpaFrameworkListByControlName("Allow privilege escalation")
		assert.NotEmpty(t, frameworks, "failed to get framework by control name 'Allow privilege escalation' %v", frameworks)
	})

	t.Run("should retrieve OPA rules (policies)", func(t *testing.T) {
		t.Parallel()

		policies, err := gs.GetOPAPolicies()
		assert.NoError(t, err)
		assert.NotNilf(t, policies,
			"failed to get all policies %v", err,
		)
	})

	t.Run("should retrieve OPA policy names", func(t *testing.T) {
		t.Parallel()

		policiesNames, err := gs.GetOPAPoliciesNamesList()
		require.NoError(t, err)
		require.NotEmptyf(t, policiesNames,
			"failed to get policies names list %v", err,
		)

		require.Greater(t, len(policiesNames), index)

		t.Run("should retrieve OPA policy by name", func(t *testing.T) {
			t.Parallel()

			policy, err := gs.GetOPAPolicyByName(policiesNames[index])
			assert.NoError(t, err)
			assert.NotNilf(t, policy,
				"failed to get policy by name: '%s', %v", policiesNames[index], err,
			)
		})
	})

	t.Run("should retrieve OPA controls", func(t *testing.T) {
		t.Parallel()

		controls, err := gs.GetOPAControls()
		assert.NoError(t, err)
		assert.NotEmptyf(t, controls,
			"failed to get all controls %v", err,
		)
	})

	t.Run("should retrieve OPA Attack Track controls", func(t *testing.T) {
		t.Parallel()

		controls, err := gs.GetOPAAttackTrackControls()
		assert.NoError(t, err)
		assert.NotEmptyf(t, controls,
			"failed to get attack track controls %v", err,
		)
	})

	t.Run("should retrieve OPA control by id or name", func(t *testing.T) {
		t.Parallel()

		controls, err := gs.GetOPAControl("C-0016")
		assert.NoError(t, err)
		assert.NotEmptyf(t, controls,
			"failed to get control 'C-0016' %v", err,
		)

		controls, err = gs.GetOPAControl("Allow privilege escalation")
		assert.NoError(t, err)
		assert.NotEmptyf(t, controls,
			"failed to get control 'Allow privilege escalation' %v", err,
		)
	})

	t.Run("should retrieve OPA controls names", func(t *testing.T) {
		t.Parallel()

		controlsNames, err := gs.GetOPAControlsNamesList()
		require.NoError(t, err)
		require.NotEmptyf(t, controlsNames,
			"failed to get controls names list %v", err,
		)

		require.Greater(t, len(controlsNames), index)

		t.Run("should retrieve OPA control by name", func(t *testing.T) {
			t.Parallel()

			control, err := gs.GetOPAControlByName(controlsNames[index])
			assert.NoError(t, err)
			assert.NotNilf(t, control,
				"failed to get control by name: '%s', %v", controlsNames[index], err,
			)
		})
	})

	t.Run("should retrieve OPA controls IDs", func(t *testing.T) {
		t.Parallel()

		controlsIDs, err := gs.GetOPAControlsIDsList()
		require.NoError(t, err)
		require.NotEmptyf(t, controlsIDs,
			"failed to get controls ids list %v", err,
		)

		require.Greater(t, len(controlsIDs), index)

		t.Run("should retrieve OPA control by ID", func(t *testing.T) {
			t.Parallel()

			control, err := gs.GetOPAControlByID(controlsIDs[index])
			assert.NoError(t, err)
			assert.NotNilf(t, control,
				"failed to get control by ID: '%s', %v", controlsIDs[index], err,
			)
		})
	})

	t.Run("should retrieve OPA frameworks", func(t *testing.T) {
		t.Parallel()

		frameworks, err := gs.GetOPAFrameworks()
		assert.NoError(t, err)
		assert.NotEmptyf(t, frameworks,
			"failed to get all frameworks %v", err,
		)
	})

	t.Run("should retrieve OPA frameworks names", func(t *testing.T) {
		t.Parallel()

		frameworksNames, err := gs.GetOPAFrameworksNamesList()
		require.NoError(t, err)
		require.NotEmptyf(t, frameworksNames,
			"failed to get frameworks names list %v", err,
		)

		t.Run("should retrieve OPA framework by name", func(t *testing.T) {
			t.Parallel()

			framework, err := gs.GetOPAFrameworkByName(frameworksNames[0])
			assert.NoError(t, err)
			assert.NotNilf(t, framework,
				"failed to get framework by name: '%s', %v", frameworksNames[0], err,
			)

			assert.NotEmptyf(t, framework.Controls,
				"failed to get controls for framework name: '%s'", framework.Name,
			)

			require.NotNil(t, framework.ControlsIDs)
			assert.NotEmptyf(t, *framework.ControlsIDs,
				"failed to get controls ids for framework name: '%s'", framework.Name,
			)

			for _, control := range framework.Controls {
				assert.NotEmptyf(t, control.Rules,
					"failed to get rules for framework name: '%s', control name: '%s'", framework.Name, control.Name,
				)
			}
		})
	})

	t.Run("should retrieve OPA control by names", func(t *testing.T) {
		t.Parallel()

		control, err := gs.GetOPAControlByFrameworkNameAndControlName("NSA", "Allow privilege escalation")
		assert.NoError(t, err)
		require.NotNilf(t, control,
			"failed to get control by framework name 'NSA' and control name 'Allow privilege escalation': %v", err,
		)
		assert.Equalf(t, "c-0016", strings.ToLower(control.ControlID),
			"wrong control for framework name 'NSA' and control name 'Allow privilege escalation' expected: 'C-0016', found %s", control.ControlID,
		)
	})

	t.Run("should retrieve list of fw subsections IDs", func(t *testing.T) {
		t.Parallel()

		subsectionsIDs, err := gs.GetControlFrameworkSubsections("C-0067", "cis-eks-t1.7.0")
		require.NoError(t, err)
		require.NotEmptyf(t, subsectionsIDs,
			"failed to get subsections ids list for control 'C-0067' in framework name 'cis-eks-t1.7.0' %v", err,
		)
		assert.ElementsMatch(t, []string{"2.1"}, subsectionsIDs)

		t.Run("should retrieve fw subsection by ID", func(t *testing.T) {
			t.Parallel()

			subsectionsIDs, err := gs.GetControlFrameworkSubsections("C-0167", "cis-aks-t1.2.0")
			assert.NoError(t, err)
			require.NotEmptyf(t, subsectionsIDs,
				"failed to get subsections ids list for control 'C-0167' in framework name 'cis-aks-t1.2.0' %v", err,
			)
			assert.ElementsMatch(t, []string{"3.1"}, subsectionsIDs)
		})
	})
}

var offlineReleaseFixtures = map[string]string{
	"frameworks": `[
		{
			"name": "NSA",
			"typeTags": ["compliance"],
			"controlsIDs": ["C-0016"]
		},
		{
			"name": "cis-eks-t1.7.0",
			"typeTags": ["compliance"],
			"controlsIDs": ["C-0067"],
			"subSections": {
				"2": {
					"name": "Control Plane Configuration",
					"id": "2",
					"subSections": {
						"1": {
							"name": "Logging",
							"id": "2.1",
							"controlsIDs": ["C-0067"]
						}
					}
				}
			}
		},
		{
			"name": "cis-aks-t1.2.0",
			"typeTags": ["compliance"],
			"controlsIDs": ["C-0167"],
			"subSections": {
				"3": {
					"name": "Worker Nodes",
					"id": "3",
					"subSections": {
						"1": {
							"name": "Worker Node Configuration Files",
							"id": "3.1",
							"controlsIDs": ["C-0167"]
						}
					}
				}
			}
		},
		{
			"name": "cis-v1.10.0",
			"typeTags": ["compliance"],
			"controlsIDs": ["C-0016"]
		}
	]`,
	"security_frameworks": `[]`,
	"controls": `[
		{
			"name": "Allow privilege escalation",
			"controlID": "C-0016",
			"rulesNames": ["rule-allow-privilege-escalation"],
			"attributes": {
				"attackTracks": [
					{
						"attackTrack": "workload-external-track",
						"categories": ["Privilege Escalation"]
					}
				]
			}
		},
		{
			"name": "Audit logs enabled",
			"controlID": "C-0067",
			"rulesNames": ["rule-allow-privilege-escalation"]
		},
		{
			"name": "Ensure kubeconfig ownership",
			"controlID": "C-0167",
			"rulesNames": ["rule-allow-privilege-escalation"]
		}
	]`,
	"rules": `[{"name": "rule-allow-privilege-escalation"}]`,
	"attack_tracks": `[
		{
			"apiVersion": "regolibrary.kubescape/v1alpha1",
			"kind": "AttackTrack",
			"metadata": {
				"name": "workload-external-track"
			}
		}
	]`,
	"FWName_CID_CName": strings.Join([]string{
		"frameworkName,ControlID,ControlName",
		"NSA,C-0016,Allow privilege escalation",
		"cis-eks-t1.7.0,C-0067,Audit logs enabled",
		"cis-aks-t1.2.0,C-0167,Ensure kubeconfig ownership",
		"cis-v1.10.0,C-0016,Allow privilege escalation",
	}, "\n") + "\n",
	"ControlID_RuleName": strings.Join([]string{
		"ControlID,RuleName",
		"C-0016,rule-allow-privilege-escalation",
		"C-0067,rule-allow-privilege-escalation",
		"C-0167,rule-allow-privilege-escalation",
	}, "\n") + "\n",
	"default_config_inputs": `{"name": "default", "settings": {"postureControlInputs": {"clusterDomain": ["cluster.local"]}}}`,
	"exceptions":            `[{"name": "exclude-kube-system", "policyType": "postureExceptionPolicy", "actions": ["alertOnly"]}]`,
}

func newFixtureReleaseServer(t *testing.T) *httptest.Server {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		name = strings.TrimSuffix(name, ".json")
		name = strings.TrimSuffix(name, ".csv")

		body, ok := offlineReleaseFixtures[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newFixtureGitRegoStore(t *testing.T, stripExt bool) *GitRegoStore {
	t.Helper()

	srv := newFixtureReleaseServer(t)
	return &GitRegoStore{
		URL:                 srv.URL,
		httpClient:          srv.Client(),
		StripFilesExtension: stripExt,
	}
}

func TestGetPoliciesMethodsNewV2(t *testing.T) {
	t.Parallel()

	gs := newFixtureGitRegoStore(t, false)
	t.Run("shoud set objects in rego store", func(t *testing.T) {
		require.NoError(t, gs.SetRegoObjects())
	})

	gs_tests(t, gs)
}

func TestGetOPAFrameworkByName(t *testing.T) {
	t.Parallel()

	gs := newFixtureGitRegoStore(t, true)

	t.Run("shoud set objects in rego store", func(t *testing.T) {
		require.NoError(t, gs.SetRegoObjects())
	})

	t.Run("shoud retrieve 'cis-v1.10.0'' framework", func(t *testing.T) {
		_, err := gs.GetOPAFrameworkByName("cis-v1.10.0")
		require.NoErrorf(t, err,
			"failed to get framework object: %v", err,
		)
	})
}

func TestGetPoliciesMethodsDevNew(t *testing.T) {
	t.Parallel()

	gs := newFixtureGitRegoStore(t, true)

	t.Run("should set the rego store", func(t *testing.T) {
		require.NoError(t, gs.SetRegoObjects())
	})

	gs_tests(t, gs)
}

func TestLiveGitRegoStore(t *testing.T) {
	if os.Getenv("REGOLIBRARY_LIVE_TESTS") != "1" {
		t.Skip("set REGOLIBRARY_LIVE_TESTS=1 to run live GitHub release tests")
	}

	t.Run("v2 release", func(t *testing.T) {
		gs := NewGitRegoStoreV2(-1)
		require.NoError(t, gs.SetRegoObjects())
		gs_tests(t, gs)
	})

	t.Run("dev release", func(t *testing.T) {
		gs := NewDevGitRegoStore(-1)
		require.NoError(t, gs.SetRegoObjects())
		gs_tests(t, gs)
	})
}

// Create a mock GitRegoStore instance
var gitRegoStoreMock = &GitRegoStore{
	Frameworks: []opapolicy.Framework{
		{
			PortalBase: armotypes.PortalBase{Name: "MITRE"},
			TypeTags:   []string{"compliance"},
		},
		{
			PortalBase: armotypes.PortalBase{Name: "NSA"},
			TypeTags:   []string{"compliance"},
		},
		{
			PortalBase: armotypes.PortalBase{Name: "security"},
			TypeTags:   []string{"security"},
		},
	}}

func TestGetOPAFrameworksByType(t *testing.T) {
	gs := gitRegoStoreMock
	complianceFrameworks, err := gs.getOPAFrameworksByType("compliance")
	assert.NoError(t, err)
	assert.NotEmptyf(t, complianceFrameworks, "failed to get all frameworks %v", err)
	assert.Equal(t, 2, len(complianceFrameworks))

	securityFrameworks, err := gs.getOPAFrameworksByType("security")
	assert.NoError(t, err)
	assert.NotEmptyf(t, securityFrameworks, "failed to get all frameworks %v", err)
	assert.Equal(t, 1, len(securityFrameworks))
}

func TestGetOPAFrameworks(t *testing.T) {
	gs := gitRegoStoreMock
	frameworks, err := gs.GetOPAFrameworks()
	assert.NoError(t, err)
	assert.NotEmptyf(t, frameworks, "failed to get all frameworks %v", err)
	assert.Equal(t, 2, len(frameworks))
}

func TestGetOPAFrameworksNamesList(t *testing.T) {
	gs := gitRegoStoreMock
	frameworksNames, err := gs.GetOPAFrameworksNamesList()
	assert.NoError(t, err)
	assert.NotEmptyf(t, frameworksNames, "failed to get all frameworks %v", err)
	assert.Equal(t, 2, len(frameworksNames))
	assert.Contains(t, frameworksNames, "MITRE")
	assert.Contains(t, frameworksNames, "NSA")
}

func TestGetOPASecurityFrameworks(t *testing.T) {
	gs := gitRegoStoreMock
	securityFrameworks, err := gs.GetOPASecurityFrameworks()
	assert.NoError(t, err)
	assert.NotEmptyf(t, securityFrameworks, "failed to get all frameworks %v", err)
	assert.Equal(t, 1, len(securityFrameworks))
}

func TestGetOPASecurityFrameworksNamesList(t *testing.T) {
	gs := gitRegoStoreMock
	securityFrameworks, err := gs.GetOPASecurityFrameworksNamesList()
	assert.NoError(t, err)
	assert.NotEmptyf(t, securityFrameworks, "failed to get all frameworks %v", err)
	assert.Equal(t, 1, len(securityFrameworks))
	assert.Contains(t, securityFrameworks, "security")
}

func TestGetOPAFrameworkTypeTags(t *testing.T) {
	gs := gitRegoStoreMock
	nsaTypeTags, err := gs.GetOPAFrameworkTypeTags("NSA")
	assert.NoError(t, err)
	assert.Equal(t, 1, len(nsaTypeTags))
	assert.Contains(t, nsaTypeTags, "compliance")

	securityTypeTags, err := gs.GetOPAFrameworkTypeTags("security")
	assert.NoError(t, err)
	assert.Equal(t, 1, len(securityTypeTags))
	assert.Contains(t, securityTypeTags, "security")
}
