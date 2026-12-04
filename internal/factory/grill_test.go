package factory

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.temporal.io/sdk/testsuite"

	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/tomlx"
)

const grillJSON = `{"summary":"s","inspected_files":["a.go"],"questions":[{"id":"q1","question":"Which store?","choices":["A","B"],"default":"A"},{"question":"Retry?","allow_freeform":true}]}`

func TestParseGrillQuestions(t *testing.T) {
	cases := map[string]string{
		"raw":      grillJSON,
		"fenced":   "```json\n" + grillJSON + "\n```",
		"preamble": "Here are my questions {not json}:\n" + grillJSON + "\nThanks!",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			q, err := ParseGrillQuestions(in, 6)
			if err != nil {
				t.Fatal(err)
			}
			if len(q.Questions) != 2 || q.Questions[0].ID != "q1" || q.Questions[1].ID != "q2" {
				t.Fatalf("questions = %+v", q.Questions)
			}
		})
	}
	if q, _ := ParseGrillQuestions(grillJSON, 1); len(q.Questions) != 1 {
		t.Fatalf("cap not applied: %+v", q.Questions)
	}
	for _, bad := range []string{"", "no json here", `{"questions":`, `{"questions":[]}`, `{"questions":[{"question":" "}]}`} {
		if _, err := ParseGrillQuestions(bad, 6); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestAppendClarificationToPrompt(t *testing.T) {
	task := "Add caching\nto the API"
	questions := GrillQuestions{Questions: []GrillQuestion{{ID: "q1", Question: "Which store?"}, {ID: "q2", Question: "TTL?", Default: "5m"}}}
	got := AppendClarificationToPrompt(task, questions, ClarificationDecision{
		Proceed: true, Answers: []ClarificationAnswer{{QuestionID: "q1", Answer: "Redis"}}, Note: "be careful",
	})
	if !strings.HasPrefix(got, task) {
		t.Fatal("original task not preserved at top")
	}
	for _, want := range []string{"Human Clarification Decisions", "Which store?", "Answer: Redis", "TTL?", "Answer: 5m", "be careful"} {
		if !strings.Contains(got, want) {
			t.Fatalf("prompt missing %q:\n%s", want, got)
		}
	}
}

func grillConfigure(cfg *Config) {
	cfg.Grill = GrillConfig{Enabled: true, Timeout: tomlx.FromStd(time.Hour), Suspend: true, MaxQuestions: 6}
}

// grillExecute returns grill JSON for the first harness invocation only.
func grillExecute(patch string) func(sandbox.Command) (sandbox.Execution, error) {
	next := wrapWithBuildSuccess(gitAwareExecute(patch))
	var mu sync.Mutex
	agentRuns := 0
	return func(cmd sandbox.Command) (sandbox.Execution, error) {
		if len(cmd.Argv) > 0 && cmd.Argv[0] == "agent" {
			mu.Lock()
			agentRuns++
			n := agentRuns
			mu.Unlock()
			if n == 1 {
				return sandbox.Execution{ExitCode: 0, Stdout: grillJSON}, nil
			}
		}
		return next(cmd)
	}
}

func TestWorkflowGrillAnsweredRunsAgentWithClarification(t *testing.T) {
	fake := sandbox.NewFake()
	fake.ExecuteFunc = grillExecute("diff --git a/greeting.py b/greeting.py")
	dir := t.TempDir()
	req := baseRequest(t)

	manifest, err := runWorkflowOpts(t, fake, req, workflowRunOptions{mutateConfig: grillConfigure, artifactDir: dir},
		func(env *testsuite.TestWorkflowEnvironment) {
			env.RegisterDelayedCallback(func() {
				res, qerr := env.QueryWorkflow("status")
				if qerr != nil {
					t.Errorf("query: %v", qerr)
					return
				}
				var status RunStatus
				if res.Get(&status) != nil || status.State != StateAwaitingClarification || status.GrillQuestions == nil {
					t.Errorf("status while waiting = %+v", status)
				}
				env.SignalWorkflow(ClarificationSignalName, ClarificationDecision{
					Proceed: true, Answers: []ClarificationAnswer{{QuestionID: "q1", Answer: "Option-B-answer"}}, Actor: "me",
				})
			}, 2*time.Second)
		})
	if err != nil {
		t.Fatal(err)
	}
	if manifest.FactoryResult != StateSucceeded {
		t.Fatalf("result = %s (%s)", manifest.FactoryResult, manifest.Error)
	}
	if !manifest.GrillConfigured || manifest.GrillOutcome != GrillOutcomeCompleted {
		t.Fatalf("grill = %v %q", manifest.GrillConfigured, manifest.GrillOutcome)
	}
	if len(fake.SuspendCalls()) != 1 || len(fake.ResumeCalls()) != 1 {
		t.Fatalf("suspend=%v resume=%v", fake.SuspendCalls(), fake.ResumeCalls())
	}
	assertCondition(t, manifest.Conditions, ConditionClarified, ConditionTrue, "Answered")
	if len(fake.Live()) != 0 {
		t.Fatalf("sandbox leaked: %v", fake.Live())
	}

	runDir := filepath.Join(dir, "runs", req.RunID)
	for _, name := range []string{ArtifactGrillQuestions, ArtifactClarification} {
		if _, err := os.Stat(filepath.Join(runDir, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
	prompt, err := os.ReadFile(filepath.Join(runDir, ArtifactAgentPrompt))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(prompt), req.Task) || !strings.Contains(string(prompt), "Option-B-answer") {
		t.Fatalf("agent prompt not clarified:\n%s", prompt)
	}
}

func TestWorkflowGrillCancelledSkipsAgent(t *testing.T) {
	fake := sandbox.NewFake()
	fake.ExecuteFunc = grillExecute("")
	dir := t.TempDir()
	req := baseRequest(t)

	manifest, err := runWorkflowOpts(t, fake, req, workflowRunOptions{mutateConfig: grillConfigure, artifactDir: dir},
		func(env *testsuite.TestWorkflowEnvironment) {
			env.RegisterDelayedCallback(func() {
				env.SignalWorkflow(ClarificationSignalName, ClarificationDecision{Proceed: false})
			}, 2*time.Second)
		})
	if err != nil {
		t.Fatal(err)
	}
	if manifest.FactoryResult != StateCancelled || manifest.GrillOutcome != GrillOutcomeCancelled {
		t.Fatalf("result=%s grill=%q", manifest.FactoryResult, manifest.GrillOutcome)
	}
	if _, err := os.Stat(filepath.Join(dir, "runs", req.RunID, ArtifactAgentPrompt)); err == nil {
		t.Fatal("coding agent ran after cancellation")
	}
	if len(fake.Live()) != 0 {
		t.Fatalf("sandbox leaked: %v", fake.Live())
	}
}
