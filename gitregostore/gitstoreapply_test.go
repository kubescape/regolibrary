package gitregostore

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// validArtifacts returns a complete, valid set of release artifacts, optionally with some content replaced.
func validArtifacts(overrides map[string]string) *releaseArtifacts {
	files := map[string]string{
		frameworksJsonFileName:            `[{"name":"new-fw"}]`,
		attackTracksJsonFileName:          `[{"metadata":{"name":"new-track"}}]`,
		controlsJsonFileName:              `[{"name":"new-control","controlID":"C-9999"}]`,
		rulesJsonFileName:                 `[{"name":"new-rule"}]`,
		frameworkControlRelationsFileName: "frameworkName,ControlID\nnew-fw,C-9999\n",
		ControlRuleRelationsFileName:      "ControlID,RuleName\nC-9999,new-rule\n",
		defaultConfigInputsFileName:       `{"settings":{"postureControlInputs":{"k":["v"]}}}`,
		systemPostureExceptionFileName:    `[{"name":"new-exception"}]`,
	}
	for k, v := range overrides {
		files[k] = v
	}
	return &releaseArtifacts{files: files, securityFrameworks: `[{"name":"new-security-fw"}]`, hasSecurity: true}
}

// populatedStore returns a store holding the state of an earlier successful pull.
func populatedStore(t *testing.T) *GitRegoStore {
	t.Helper()
	gs := &GitRegoStore{}
	require.NoError(t, gs.applyRelease(context.Background(), validArtifacts(map[string]string{
		frameworksJsonFileName:         `[{"name":"old-fw"}]`,
		attackTracksJsonFileName:       `[{"metadata":{"name":"old-track"}}]`,
		controlsJsonFileName:           `[{"name":"old-control","controlID":"C-0001"}]`,
		rulesJsonFileName:              `[{"name":"old-rule"}]`,
		systemPostureExceptionFileName: `[{"name":"old-exception"}]`,
	})))
	return gs
}

// storeSnapshot captures everything applyRelease publishes.
type storeSnapshot struct {
	frameworks, controls, attackTrackControls, rules, tracks, exceptions []string
	controlRuleRows, frameworkControlRows                                int
	defaultConfigInputs                                                  string
}

func snapshot(gs *GitRegoStore) storeSnapshot {
	gs.frameworksLock.RLock()
	defer gs.frameworksLock.RUnlock()
	gs.controlsLock.RLock()
	defer gs.controlsLock.RUnlock()
	gs.attackTrackControlsLock.RLock()
	defer gs.attackTrackControlsLock.RUnlock()
	gs.rulesLock.RLock()
	defer gs.rulesLock.RUnlock()
	gs.controlRelationsLock.RLock()
	defer gs.controlRelationsLock.RUnlock()
	gs.frameworkRelationsLock.RLock()
	defer gs.frameworkRelationsLock.RUnlock()
	gs.attackTracksLock.RLock()
	defer gs.attackTracksLock.RUnlock()
	gs.DefaultConfigInputsLock.RLock()
	defer gs.DefaultConfigInputsLock.RUnlock()
	gs.systemPostureExceptionPoliciesLock.RLock()
	defer gs.systemPostureExceptionPoliciesLock.RUnlock()

	s := storeSnapshot{
		controlRuleRows:      gs.ControlRuleRelations.Nrow(),
		frameworkControlRows: gs.FrameworkControlRelations.Nrow(),
	}
	for _, f := range gs.Frameworks {
		s.frameworks = append(s.frameworks, f.Name)
	}
	for _, c := range gs.Controls {
		s.controls = append(s.controls, c.Name)
	}
	for _, c := range gs.AttackTrackControls {
		s.attackTrackControls = append(s.attackTrackControls, c.Name)
	}
	for _, r := range gs.Rules {
		s.rules = append(s.rules, r.Name)
	}
	for _, a := range gs.AttackTracks {
		s.tracks = append(s.tracks, a.Metadata["name"].(string))
	}
	for _, e := range gs.SystemPostureExceptionPolicies {
		s.exceptions = append(s.exceptions, e.Name)
	}
	if v, ok := gs.DefaultConfigInputs.Settings.PostureControlInputs["k"]; ok && len(v) == 1 {
		s.defaultConfigInputs = v[0]
	}
	return s
}

func TestApplyReleaseAppliesAllArtifacts(t *testing.T) {
	gs := &GitRegoStore{}

	require.NoError(t, gs.applyRelease(context.Background(), validArtifacts(nil)))

	got := snapshot(gs)
	assert.Equal(t, []string{"new-fw", "new-security-fw"}, got.frameworks)
	assert.Equal(t, []string{"new-control"}, got.controls)
	assert.Equal(t, []string{"new-rule"}, got.rules)
	assert.Equal(t, []string{"new-track"}, got.tracks)
	assert.Equal(t, []string{"new-exception"}, got.exceptions)
	assert.Equal(t, 1, got.controlRuleRows)
	assert.Equal(t, 1, got.frameworkControlRows)
	assert.Equal(t, "v", got.defaultConfigInputs)
}

// Artifacts are processed in alphabetical order (frameworks first), so the malformed artifacts below are
// processed after artifacts that, before staging, would already have replaced the live data.
func TestApplyReleaseFailureLeavesStoreUnchanged(t *testing.T) {
	malformed := []struct {
		name      string
		overrides map[string]string
		art       func(*releaseArtifacts)
	}{
		{name: "malformed rules (processed last)", overrides: map[string]string{rulesJsonFileName: `[{"name":`}},
		{name: "malformed exceptions", overrides: map[string]string{systemPostureExceptionFileName: `{not json`}},
		{name: "malformed controls", overrides: map[string]string{controlsJsonFileName: `[`}},
		{name: "malformed attack tracks", overrides: map[string]string{attackTracksJsonFileName: `nope`}},
		{name: "malformed default config inputs", overrides: map[string]string{defaultConfigInputsFileName: `[]`}},
		{name: "malformed frameworks", overrides: map[string]string{frameworksJsonFileName: `{`}},
		{name: "malformed security frameworks", art: func(a *releaseArtifacts) { a.securityFrameworks = `oops` }},
		{name: "invalid control/rule relations CSV", overrides: map[string]string{ControlRuleRelationsFileName: "a,b\n1,2,3\n"}},
		{name: "invalid framework/control relations CSV", overrides: map[string]string{frameworkControlRelationsFileName: "a,b\n\"1,2\n"}},
	}

	for _, tt := range malformed {
		t.Run(tt.name, func(t *testing.T) {
			gs := populatedStore(t)
			before := snapshot(gs)
			require.Equal(t, []string{"old-rule"}, before.rules)

			artifacts := validArtifacts(tt.overrides)
			if tt.art != nil {
				tt.art(artifacts)
			}

			require.Error(t, gs.applyRelease(context.Background(), artifacts))
			assert.Equal(t, before, snapshot(gs), "a failed apply must not change the store")
		})
	}
}

func TestApplyReleaseCancelledBeforePublishLeavesStoreUnchanged(t *testing.T) {
	gs := populatedStore(t)
	before := snapshot(gs)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := gs.applyRelease(ctx, validArtifacts(nil))
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, before, snapshot(gs))
}

func TestApplyReleaseCancelledWhileWaitingForPublicationLocks(t *testing.T) {
	gs := populatedStore(t)
	before := snapshot(gs)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gs.rulesLock.RLock()
	errCh := make(chan error, 1)
	go func() { errCh <- gs.applyRelease(ctx, validArtifacts(nil)) }()

	time.Sleep(50 * time.Millisecond)
	cancel()
	gs.rulesLock.RUnlock()

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("applyRelease did not return")
	}
	assert.Equal(t, before, snapshot(gs))
}

func TestApplyReleaseFailureOnEmptyStoreStaysEmpty(t *testing.T) {
	gs := &GitRegoStore{}

	require.Error(t, gs.applyRelease(context.Background(), validArtifacts(map[string]string{rulesJsonFileName: `[`})))

	assert.Equal(t, storeSnapshot{}, snapshot(gs))
}

func TestApplyReleaseRetryAfterFailureSucceeds(t *testing.T) {
	gs := populatedStore(t)
	before := snapshot(gs)

	require.Error(t, gs.applyRelease(context.Background(), validArtifacts(map[string]string{rulesJsonFileName: `[`})))
	assert.Equal(t, before, snapshot(gs))

	require.NoError(t, gs.applyRelease(context.Background(), validArtifacts(nil)))
	got := snapshot(gs)
	assert.Equal(t, []string{"new-rule"}, got.rules)
	assert.Equal(t, []string{"new-control"}, got.controls)
	assert.Equal(t, []string{"new-fw", "new-security-fw"}, got.frameworks)
	assert.Equal(t, []string{"new-exception"}, got.exceptions)
}

// End to end: the download succeeds completely but one artifact cannot be decoded.
func TestSetRegoObjectsMalformedArtifactLeavesStoreUnchanged(t *testing.T) {
	rs := newReleaseServer(t)
	rs.extra["rules"] = `[{"name":`
	gs := rs.oldStore()

	err := gs.SetRegoObjectsWithContext(context.Background())
	require.Error(t, err)
	assertStoreUntouched(t, gs)

	rs.mu.Lock()
	delete(rs.extra, "rules")
	rs.mu.Unlock()

	require.NoError(t, gs.SetRegoObjectsWithContext(context.Background()))
	require.Len(t, gs.Rules, 1)
	assert.Equal(t, "new-rule", gs.Rules[0].Name)
}

// Readers holding several store locks at once must never see a mix of two states, and publishing must not
// deadlock with the public getters that nest those locks. Run with -race.
func TestApplyReleaseConcurrentReadersSeeConsistentState(t *testing.T) {
	stateA := validArtifacts(map[string]string{
		frameworksJsonFileName:       `[{"name":"A","controls":[{"name":"A","controlID":"C-9999"}]}]`,
		controlsJsonFileName:         `[{"name":"A","controlID":"C-9999"}]`,
		rulesJsonFileName:            `[{"name":"A"}]`,
		ControlRuleRelationsFileName: "ControlID,RuleName\nC-9999,A\n",
	})
	stateB := validArtifacts(map[string]string{
		frameworksJsonFileName:       `[{"name":"B","controls":[{"name":"B","controlID":"C-9999"}]}]`,
		controlsJsonFileName:         `[{"name":"B","controlID":"C-9999"}]`,
		rulesJsonFileName:            `[{"name":"B"}]`,
		ControlRuleRelationsFileName: "ControlID,RuleName\nC-9999,B\n",
	})
	stateA.hasSecurity, stateB.hasSecurity = false, false

	gs := &GitRegoStore{}
	require.NoError(t, gs.applyRelease(context.Background(), stateA))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mixed sync.Map
	// getterRounds counts completed rounds of the getter readers, so the
	// publisher can wait for them to run during publication instead of
	// finishing before any reader is scheduled.
	var getterRounds atomic.Int64

	// readers that hold all the locks, in the order used by the publisher: any mix of states is visible here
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
				s := snapshot(gs)
				if s.frameworks[0] != s.controls[0] || s.controls[0] != s.rules[0] {
					mixed.Store(s.frameworks[0]+s.controls[0]+s.rules[0], true)
				}
			}
		}()
	}

	// readers using the public getters, which nest the locks in their own way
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
				// C-9999, its rule and the controls list exist in both states.
				_, err := gs.GetOPAControlByID("C-9999")
				assert.NoError(t, err)
				_, err = gs.GetOPAPolicies()
				assert.NoError(t, err)
				_, err = gs.GetOPAControls()
				assert.NoError(t, err)
				// Framework A or B exists depending on the state, so a lookup
				// may only fail because the framework is not there.
				for _, name := range []string{"A", "B"} {
					_, err = gs.GetOPAFrameworkByName(name)
					assertFoundOrNotFound(t, err)
					_, err = gs.GetOPAControlByFrameworkNameAndControlName(name, name)
					assertFoundOrNotFound(t, err)
				}
				_, err = gs.GetControlFrameworkSubsections("C-9999", "A")
				assertFoundOrNotFound(t, err)
				getterRounds.Add(1)
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			// let the getter readers make progress between publications
			waitFor := getterRounds.Load() + 4
			deadline := time.Now().Add(5 * time.Second)
			for getterRounds.Load() < waitFor && time.Now().Before(deadline) {
				runtime.Gosched()
			}
			if !assert.GreaterOrEqual(t, getterRounds.Load(), waitFor, "getter readers made no progress") {
				return
			}
			next := stateA
			if i%2 == 0 {
				next = stateB
			}
			assert.NoError(t, gs.applyRelease(context.Background(), next))
		}
	}()

	require.NoError(t, awaitPublicationAndReaders(30*time.Second, done, stop, &wg))

	mixed.Range(func(k, _ any) bool {
		t.Errorf("a reader observed a partially applied state: %v", k)
		return true
	})
}

func TestApplyReleaseConcurrentAllGettersNoDeadlockOrRace(t *testing.T) {
	makeState := func(label string) *releaseArtifacts {
		artifacts := validArtifacts(map[string]string{
			frameworksJsonFileName:            `[{"name":"fw-empty-` + label + `","typeTags":["compliance"]},{"name":"fw-pop-` + label + `","typeTags":["compliance"],"controls":[{"name":"ctrl-` + label + `","controlID":"C-9999"}]}]`,
			controlsJsonFileName:              `[{"name":"ctrl-` + label + `","controlID":"C-9999"}]`,
			rulesJsonFileName:                 `[{"name":"rule-` + label + `"}]`,
			frameworkControlRelationsFileName: "frameworkName,ControlID\nfw-empty-" + label + ",C-9999\nfw-pop-" + label + ",C-9999\n",
			ControlRuleRelationsFileName:      "ControlID,RuleName\nC-9999,rule-" + label + "\n",
		})
		artifacts.securityFrameworks = `[{"name":"sec-fw-` + label + `","typeTags":["security"]}]`
		artifacts.hasSecurity = true
		return artifacts
	}

	stateA := makeState("A")
	stateB := makeState("B")

	gs := &GitRegoStore{}
	require.NoError(t, gs.applyRelease(context.Background(), stateA))

	stop := make(chan struct{})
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
				_, _ = gs.GetOPAPolicies()
				_, _ = gs.GetOPAPoliciesNamesList()
				_, _ = gs.GetOPAPolicyByName("rule-A")
				_, _ = gs.GetAttackTracks()
				_, _ = gs.GetOPAControlByName("ctrl-A")
				_, _ = gs.GetOPAControlByID("C-9999")
				_, _ = gs.GetOPAControlByFrameworkNameAndControlName("fw-pop-A", "ctrl-A")
				_, _ = gs.GetOPAControlByFrameworkNameAndControlName("fw-pop-B", "ctrl-B")
				_, _ = gs.GetOPAControl("C-9999")
				_, _ = gs.GetOPAControls()
				_, _ = gs.GetOPAAttackTrackControls()
				_, _ = gs.GetAttackTrackCategoriesByControlIDAndAttackTrackName("C-9999", "track")
				_, _ = gs.GetOPAControlsNamesList()
				_, _ = gs.GetOPAControlsIDsList()
				_ = gs.GetOpaFrameworkListByControlName("ctrl-A")
				_ = gs.GetOpaFrameworkListByControlID("C-9999")
				_, _ = gs.GetControlFrameworkSubsections("C-9999", "fw-empty-A")
				_, _ = gs.GetOPAFrameworks()
				_, _ = gs.GetOPAFrameworksNamesList()
				_, _ = gs.GetOPASecurityFrameworks()
				_, _ = gs.GetOPASecurityFrameworksNamesList()
				_, _ = gs.GetOPAFrameworkTypeTags("fw-empty-A")
				_, _ = gs.GetOPAFrameworkTypeTags("fw-empty-B")
				_, _ = gs.GetOPAFrameworkByName("fw-empty-A")
				_, _ = gs.GetOPAFrameworkByName("fw-pop-A")
				_, _ = gs.GetDefaultConfigInputs()
				_, _ = gs.GetSystemPostureExceptionPolicies()
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			next := stateA
			if i%2 == 0 {
				next = stateB
			}
			assert.NoError(t, gs.applyRelease(context.Background(), next))
		}
	}()

	require.NoError(t, awaitPublicationAndReaders(15*time.Second, done, stop, &wg))
}

// awaitPublicationAndReaders waits for the publisher to close done, then
// closes stop and waits for the readers in wg to return. One deadline covers
// both steps: a reader blocked inside a getter never sees stop, so waiting for
// it without a deadline would hang until the package-level test timeout.
// stop is closed on every path, so readers that are not blocked can exit.
func awaitPublicationAndReaders(timeout time.Duration, done <-chan struct{}, stop chan<- struct{}, wg *sync.WaitGroup) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
		close(stop)
		return fmt.Errorf("applyRelease did not finish within %v: possible deadlock with concurrent readers", timeout)
	}
	close(stop)

	readersDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(readersDone)
	}()
	select {
	case <-readersDone:
		return nil
	case <-timer.C:
		return fmt.Errorf("readers did not stop within %v: a reader is blocked inside a getter", timeout)
	}
}

func TestAwaitPublicationAndReaders(t *testing.T) {
	const timeout = 100 * time.Millisecond

	t.Run("publisher and readers finish", func(t *testing.T) {
		done, stop := make(chan struct{}), make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-stop
		}()
		close(done)
		require.NoError(t, awaitPublicationAndReaders(timeout, done, stop, &wg))
	})

	t.Run("publisher does not finish", func(t *testing.T) {
		done, stop := make(chan struct{}), make(chan struct{})
		var wg sync.WaitGroup
		err := awaitPublicationAndReaders(timeout, done, stop, &wg)
		require.ErrorContains(t, err, "applyRelease did not finish")
		select {
		case <-stop:
		default:
			t.Fatal("stop was not closed")
		}
	})

	t.Run("a reader is blocked after publication", func(t *testing.T) {
		done, stop := make(chan struct{}), make(chan struct{})
		blocked := make(chan struct{})
		defer close(blocked)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-blocked // ignores stop, like a reader stuck inside a getter
		}()
		close(done)
		start := time.Now()
		err := awaitPublicationAndReaders(timeout, done, stop, &wg)
		require.ErrorContains(t, err, "readers did not stop")
		require.Less(t, time.Since(start), 10*timeout)
	})

	t.Run("publication and reader shutdown share one deadline", func(t *testing.T) {
		const (
			timeout     = 400 * time.Millisecond
			publication = 300 * time.Millisecond
		)
		done, stop := make(chan struct{}), make(chan struct{})
		blocked := make(chan struct{})
		defer close(blocked)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-blocked
		}()
		go func() {
			time.Sleep(publication)
			close(done)
		}()
		start := time.Now()
		err := awaitPublicationAndReaders(timeout, done, stop, &wg)
		require.ErrorContains(t, err, "readers did not stop")
		// A deadline restarted after publication would return near
		// publication+timeout (700ms) instead of near timeout.
		require.Less(t, time.Since(start), publication+timeout*3/4)
	})
}

// assertFoundOrNotFound accepts a successful lookup or a "not found" error.
func assertFoundOrNotFound(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		assert.Contains(t, err.Error(), "not found")
	}
}
