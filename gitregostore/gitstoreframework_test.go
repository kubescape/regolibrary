package gitregostore

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	opapolicy "github.com/kubescape/opa-utils/reporthandling"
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

// Publishing releases while list lookups run must neither deadlock nor hand
// back a mix of two releases. The frameworks list their controls inline
// without rules, so every lookup fills the rules from the controls and rules
// of the store, the path that nests the control and rule locks. Each release
// names its framework, control and rule after itself, so a framework whose
// rules come from the other release shows a mixed snapshot. Run with -race.
func TestPublicationWithRepeatedFrameworkListLookups(t *testing.T) {
	release := func(label string) *releaseArtifacts {
		art := validArtifacts(map[string]string{
			frameworksJsonFileName:            `[{"name":"fw-` + label + `","typeTags":["compliance"],"controls":[{"name":"ctl-` + label + `","controlID":"C-9999"}]}]`,
			controlsJsonFileName:              `[{"name":"ctl-` + label + `","controlID":"C-9999"}]`,
			rulesJsonFileName:                 `[{"name":"rule-` + label + `"}]`,
			frameworkControlRelationsFileName: "frameworkName,ControlID\nfw-" + label + ",C-9999\n",
			ControlRuleRelationsFileName:      "ControlID,RuleName\nC-9999,rule-" + label + "\n",
		})
		art.securityFrameworks = `[{"name":"sec-` + label + `","typeTags":["security"],"controls":[{"name":"ctl-` + label + `","controlID":"C-9999"}]}]`
		art.hasSecurity = true
		return art
	}
	stateA, stateB := release("A"), release("B")

	gs := &GitRegoStore{}
	require.NoError(t, gs.applyRelease(context.Background(), stateA))

	// checkConsistent fails if a framework's filled rules come from the
	// other release than the framework itself.
	checkConsistent := func(fw opapolicy.Framework) {
		label := fw.Name[len(fw.Name)-1:]
		for _, c := range fw.Controls {
			if assert.Len(t, c.Rules, 1, "framework %s", fw.Name) {
				assert.Equal(t, "rule-"+label, c.Rules[0].Name, "framework %s has rules from another release", fw.Name)
			}
		}
	}

	stop := make(chan struct{})
	var rounds atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				fws, err := gs.GetOPAFrameworks()
				if assert.NoError(t, err) {
					for _, fw := range fws {
						checkConsistent(fw)
					}
				}
				secs, err := gs.GetOPASecurityFrameworks()
				if assert.NoError(t, err) {
					for _, fw := range secs {
						checkConsistent(fw)
					}
				}
				for _, label := range []string{"A", "B"} {
					if fw, err := gs.GetOPAFrameworkByName("fw-" + label); err == nil {
						checkConsistent(*fw)
					} else {
						assertFoundOrNotFound(t, err)
					}
				}
				rounds.Add(1)
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			// let the readers run between publications
			waitFor := rounds.Load() + 4
			for deadline := time.Now().Add(5 * time.Second); rounds.Load() < waitFor && time.Now().Before(deadline); {
				runtime.Gosched()
			}
			next := stateA
			if i%2 == 0 {
				next = stateB
			}
			assert.NoError(t, gs.applyRelease(context.Background(), next))
		}
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("applyRelease did not finish: deadlock with concurrent framework list lookups")
	}
	close(stop)
	wg.Wait()
	assert.Positive(t, rounds.Load(), "the readers never ran")
}
