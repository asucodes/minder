// SPDX-FileCopyrightText: Copyright 2026 The Minder Authors
// SPDX-License-Identifier: Apache-2.0

// Package plan describes a rendered remediation: the exact requests or file
// changes a remediator would make, without making them. A plan can be written
// to a file, reviewed, and executed later with a different (narrower) token.
package plan

import (
	"context"
	"fmt"
	"io"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/mindersec/minder/internal/engine/interfaces"
)

// Version is the plan file format version.
const Version = 1

// Planner is implemented by remediators that can render their changes
// without applying them. Planning only reads; all writes happen in Execute.
type Planner interface {
	Plan(ctx context.Context, ent proto.Message, params interfaces.ActionsParams) (*Plan, error)
}

// Plan is a rendered remediation for one rule on one entity.
type Plan struct {
	Version     int    `json:"version"`
	RuleType    string `json:"rule_type,omitempty"`
	Rule        string `json:"rule,omitempty"`
	Entity      string `json:"entity,omitempty"`
	Remediation string `json:"remediation"`
	// Requires lists the provider permissions needed to execute the plan,
	// e.g. "administration:write" for GitHub fine-grained tokens.
	Requires []string `json:"requires,omitempty"`
	// Note explains why the plan has no steps, if it has none.
	Note  string `json:"note,omitempty"`
	Steps []Step `json:"steps"`
}

// Step is one write. Exactly one field is set.
type Step struct {
	HTTP        *HTTPStep        `json:"http,omitempty"`
	PullRequest *PullRequestStep `json:"pull_request,omitempty"`
}

// HTTPStep is a single REST call, already rendered.
type HTTPStep struct {
	Method   string `json:"method"`
	Endpoint string `json:"endpoint"`
	Body     string `json:"body,omitempty"`
}

// PullRequestStep opens a pull request with the given file changes.
type PullRequestStep struct {
	Owner  string `json:"owner"`
	Repo   string `json:"repo"`
	Base   string `json:"base"`
	Branch string `json:"branch"`
	// BaseCommit is the commit the changes were computed against. Execute
	// refuses to run if the base branch has moved.
	BaseCommit string       `json:"base_commit"`
	Title      string       `json:"title"`
	Body       string       `json:"body"`
	Files      []FileChange `json:"files"`
}

// FileChange is the new state of one file, plus a diff for review.
type FileChange struct {
	Path    string `json:"path"`
	Mode    string `json:"mode,omitempty"`
	Delete  bool   `json:"delete,omitempty"`
	Content string `json:"content,omitempty"`
	Diff    string `json:"diff,omitempty"`
}

// WriteText writes a human-readable summary of the plan.
func (p *Plan) WriteText(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Remediation plan: %s (%s) on %s\n", p.RuleType, p.Remediation, p.Entity)
	if len(p.Requires) > 0 {
		fmt.Fprintf(&b, "Token needs: %s\n", strings.Join(p.Requires, ", "))
	}
	if len(p.Steps) == 0 {
		fmt.Fprintf(&b, "\nNothing to do: %s\n", p.Note)
	}
	for i, s := range p.Steps {
		fmt.Fprintf(&b, "\nStep %d: ", i+1)
		switch {
		case s.HTTP != nil:
			fmt.Fprintf(&b, "%s %s\n", s.HTTP.Method, s.HTTP.Endpoint)
			if s.HTTP.Body != "" {
				fmt.Fprintf(&b, "%s\n", s.HTTP.Body)
			}
		case s.PullRequest != nil:
			pr := s.PullRequest
			fmt.Fprintf(&b, "open a pull request on %s/%s\n", pr.Owner, pr.Repo)
			fmt.Fprintf(&b, "  %s <- %s (base commit %s)\n", pr.Base, pr.Branch, short(pr.BaseCommit))
			fmt.Fprintf(&b, "  title: %s\n", pr.Title)
			for _, f := range pr.Files {
				if f.Diff != "" {
					fmt.Fprintf(&b, "\n%s", f.Diff)
				} else if f.Delete {
					fmt.Fprintf(&b, "\n  delete %s\n", f.Path)
				}
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
