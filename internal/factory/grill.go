package factory

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ClarificationSignalName is the Temporal signal that answers a run's grill gate.
const ClarificationSignalName = "clarification-decision"

// Grill outcomes record how the pre-agent clarification gate ended.
const (
	GrillOutcomeCompleted = "COMPLETED"
	GrillOutcomeCancelled = "CANCELLED"
	GrillOutcomeTimeout   = "TIMEOUT"
	GrillOutcomeSkipped   = "SKIPPED"
	GrillOutcomeFailed    = "FAILED"
)

// GrillQuestion is one clarifying question asked before the coding agent runs.
type GrillQuestion struct {
	ID        string `json:"id"`
	Question  string `json:"question"`
	Rationale string `json:"rationale,omitempty"`
	// File is an optional code citation that motivated the question.
	File          string   `json:"file,omitempty"`
	Choices       []string `json:"choices,omitempty"`
	Default       string   `json:"default,omitempty"`
	AllowFreeform bool     `json:"allow_freeform,omitempty"`
}

// GrillQuestions is the structured output of the grill step.
type GrillQuestions struct {
	Summary        string          `json:"summary,omitempty"`
	InspectedFiles []string        `json:"inspected_files,omitempty"`
	Questions      []GrillQuestion `json:"questions"`
	GeneratedAt    time.Time       `json:"generated_at"`
}

// ClarificationAnswer answers one question.
type ClarificationAnswer struct {
	QuestionID string `json:"question_id"`
	Answer     string `json:"answer"`
}

// ClarificationDecision is the payload of the clarification signal.
type ClarificationDecision struct {
	// Proceed false cancels the run instead of answering.
	Proceed   bool                  `json:"proceed"`
	Answers   []ClarificationAnswer `json:"answers,omitempty"`
	Note      string                `json:"note,omitempty"`
	Actor     string                `json:"actor,omitempty"`
	DecidedAt time.Time             `json:"decided_at,omitempty"`
}

// BuildGrillPrompt instructs the agent to ask clarifying questions without
// changing anything.
func BuildGrillPrompt(task string, maxQuestions int) string {
	if maxQuestions <= 0 {
		maxQuestions = DefaultGrillMaxQuestions
	}
	var b strings.Builder
	b.WriteString("You are in a read-only clarification phase. Do NOT implement the task yet.\n\n")
	b.WriteString("Read and inspect the checked-out repository to understand it, WITHOUT modifying, creating, ")
	b.WriteString("or deleting any file, and without running anything that changes the working tree.\n")
	b.WriteString("Identify the highest-impact design decisions, ambiguities, edge cases and trade-offs ")
	b.WriteString("for the task below, then ask a human about them.\n\n")
	fmt.Fprintf(&b, "Ask between 1 and %d concise questions. ", maxQuestions)
	b.WriteString("Output ONLY a single valid JSON object (or one fenced ```json block) with this shape:\n")
	b.WriteString(`{"summary": "...", "inspected_files": ["..."], "questions": [{"id": "q1", "question": "...", "rationale": "...", "file": "optional/path.go", "choices": ["Option A", "Option B"], "default": "Option A", "allow_freeform": true}]}`)
	b.WriteString("\n\nTask:\n")
	b.WriteString(task)
	b.WriteString("\n")
	return b.String()
}

// ParseGrillQuestions extracts and validates structured questions from agent
// output that may be raw JSON, a fenced block, or JSON surrounded by prose.
func ParseGrillQuestions(output string, maxQuestions int) (GrillQuestions, error) {
	if strings.TrimSpace(output) == "" {
		return GrillQuestions{}, errors.New("grill output is empty")
	}
	var parsed GrillQuestions
	found := false
	var lastErr error
	for _, candidate := range jsonCandidates(output) {
		var q GrillQuestions
		if err := json.Unmarshal([]byte(candidate), &q); err != nil {
			lastErr = err
			continue
		}
		if len(q.Questions) == 0 {
			lastErr = errors.New("no questions in JSON object")
			continue
		}
		parsed, found = q, true
		break
	}
	if !found {
		if lastErr == nil {
			lastErr = errors.New("no JSON object found")
		}
		return GrillQuestions{}, fmt.Errorf("parse grill questions: %w", lastErr)
	}

	if maxQuestions > 0 && len(parsed.Questions) > maxQuestions {
		parsed.Questions = parsed.Questions[:maxQuestions]
	}
	valid := parsed.Questions[:0]
	for _, q := range parsed.Questions {
		q.Question = strings.TrimSpace(q.Question)
		if q.Question == "" {
			continue
		}
		valid = append(valid, q)
	}
	if len(valid) == 0 {
		return GrillQuestions{}, errors.New("parse grill questions: every question was empty")
	}
	seen := make(map[string]bool, len(valid))
	for i := range valid {
		id := strings.TrimSpace(valid[i].ID)
		if id == "" || seen[id] {
			id = fmt.Sprintf("q%d", i+1)
		}
		seen[id] = true
		valid[i].ID = id
	}
	parsed.Questions = valid
	return parsed, nil
}

// jsonCandidates returns fenced blocks first, then the raw text, then each
// balanced top-level object found in the text.
func jsonCandidates(output string) []string {
	var out []string
	rest := output
	for {
		start := strings.Index(rest, "```")
		if start < 0 {
			break
		}
		body := rest[start+3:]
		end := strings.Index(body, "```")
		if end < 0 {
			break
		}
		block := body[:end]
		if nl := strings.IndexByte(block, '\n'); nl >= 0 && !strings.ContainsAny(block[:nl], "{[") {
			block = block[nl+1:]
		}
		out = append(out, strings.TrimSpace(block))
		rest = body[end+3:]
	}
	out = append(out, strings.TrimSpace(output))
	out = append(out, balancedObjects(output)...)
	return out
}

// balancedObjects scans for top-level {...} spans, honouring JSON strings.
func balancedObjects(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			continue
		}
		depth, inString, escaped := 0, false, false
		for j := i; j < len(s); j++ {
			c := s[j]
			switch {
			case escaped:
				escaped = false
			case inString && c == '\\':
				escaped = true
			case c == '"':
				inString = !inString
			case inString:
			case c == '{':
				depth++
			case c == '}':
				depth--
				if depth == 0 {
					out = append(out, s[i:j+1])
					i = j
					j = len(s)
				}
			}
		}
	}
	return out
}

// AppendClarificationToPrompt keeps the original task verbatim and appends the
// human's answers in a delimited section.
func AppendClarificationToPrompt(originalTask string, questions GrillQuestions, decision ClarificationDecision) string {
	answers := make(map[string]string, len(decision.Answers))
	for _, a := range decision.Answers {
		answers[a.QuestionID] = a.Answer
	}
	var b strings.Builder
	b.WriteString(originalTask)
	b.WriteString("\n\n---\n## Human Clarification Decisions\n\n")
	b.WriteString("The following questions were asked before implementation and answered by a human. Treat the answers as requirements.\n")
	for i, q := range questions.Questions {
		answer := strings.TrimSpace(answers[q.ID])
		if answer == "" {
			answer = q.Default
		}
		if answer == "" {
			answer = "(no answer given; use your best judgement)"
		}
		fmt.Fprintf(&b, "\n%d. [%s] %s\n   Answer: %s\n", i+1, q.ID, q.Question, answer)
	}
	if note := strings.TrimSpace(decision.Note); note != "" {
		fmt.Fprintf(&b, "\nAdditional note from the human: %s\n", note)
	}
	b.WriteString("\n---\n")
	return b.String()
}
