package gitregostore

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// embeddedControlsStore returns a store whose framework lists its controls
// inline, without their rules, so lookups take the fill path that adds the
// rules to each embedded control.
func embeddedControlsStore(t *testing.T) *GitRegoStore {
	t.Helper()
	art := validArtifacts(map[string]string{
		frameworksJsonFileName:       `[{"name":"fw","typeTags":["compliance"],"controls":[{"name":"ctl","controlID":"C-9999"}]}]`,
		controlsJsonFileName:         `[{"name":"ctl","controlID":"C-9999"}]`,
		rulesJsonFileName:            `[{"name":"rule","guid":"rule-guid"}]`,
		ControlRuleRelationsFileName: "ControlID,RuleName\nC-9999,rule\n",
	})
	art.hasSecurity = false
	gs := &GitRegoStore{}
	require.NoError(t, gs.applyRelease(context.Background(), art))
	return gs
}

// storedControlRules returns the rule counts of the stored framework's
// embedded controls, read under the frameworks lock.
func storedControlRules(gs *GitRegoStore) []int {
	gs.frameworksLock.RLock()
	defer gs.frameworksLock.RUnlock()
	var counts []int
	for _, c := range gs.Frameworks[0].Controls {
		counts = append(counts, len(c.Rules))
	}
	return counts
}

// A framework lookup returns the framework with its controls' rules filled in,
// but must fill a copy: the stored framework keeps its controls as published.
func TestFrameworkLookupsDoNotChangeTheStoredFramework(t *testing.T) {
	lookups := map[string]func(gs *GitRegoStore) error{
		"GetOPAFrameworkByName": func(gs *GitRegoStore) error {
			fw, err := gs.GetOPAFrameworkByName("fw")
			if err == nil {
				require.Len(t, fw.Controls, 1)
				assert.Len(t, fw.Controls[0].Rules, 1)
			}
			return err
		},
		"GetOPAControlByFrameworkNameAndControlName": func(gs *GitRegoStore) error {
			control, err := gs.GetOPAControlByFrameworkNameAndControlName("fw", "ctl")
			if err == nil {
				assert.Len(t, control.Rules, 1)
			}
			return err
		},
		"GetOPAFrameworks": func(gs *GitRegoStore) error {
			fws, err := gs.GetOPAFrameworks()
			if err == nil {
				require.Len(t, fws, 1)
				assert.Len(t, fws[0].Controls[0].Rules, 1)
			}
			return err
		},
	}
	for name, lookup := range lookups {
		t.Run(name, func(t *testing.T) {
			gs := embeddedControlsStore(t)
			require.Equal(t, []int{0}, storedControlRules(gs))

			require.NoError(t, lookup(gs))
			assert.Equal(t, []int{0}, storedControlRules(gs), "the lookup wrote rules into the stored framework")
		})
	}
}

// Framework lookups hold only read locks, so concurrent lookups of the same
// framework must each get their own filled controls and leave the stored
// framework unchanged.
func TestConcurrentFrameworkLookupsLeaveTheStoredFrameworkUnchanged(t *testing.T) {
	gs := embeddedControlsStore(t)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 50; j++ {
				fw, err := gs.GetOPAFrameworkByName("fw")
				if assert.NoError(t, err) {
					assert.Len(t, fw.Controls[0].Rules, 1)
				}
				control, err := gs.GetOPAControlByFrameworkNameAndControlName("fw", "ctl")
				if assert.NoError(t, err) {
					assert.Len(t, control.Rules, 1)
				}
				_, err = gs.GetOPAFrameworks()
				assert.NoError(t, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	assert.Equal(t, []int{0}, storedControlRules(gs))
}

// A returned framework belongs to the caller: changing its controls must not
// change the stored framework, or the next lookup.
func TestChangingAReturnedFrameworkLeavesTheStoreUnchanged(t *testing.T) {
	gs := embeddedControlsStore(t)

	fw, err := gs.GetOPAFrameworkByName("fw")
	require.NoError(t, err)
	fw.Controls[0].Name = "changed"

	again, err := gs.GetOPAFrameworkByName("fw")
	require.NoError(t, err)
	assert.Equal(t, "ctl", again.Controls[0].Name)
	control, err := gs.GetOPAControlByFrameworkNameAndControlName("fw", "ctl")
	require.NoError(t, err)
	assert.Equal(t, "C-9999", control.ControlID)
}
