// SPDX-FileCopyrightText: Copyright 2026 The Minder Authors
// SPDX-License-Identifier: Apache-2.0

package pull_request

import (
	"context"
	"fmt"
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/pmezard/go-difflib/difflib"
	"google.golang.org/protobuf/proto"

	"github.com/mindersec/minder/internal/engine/actions/remediate/plan"
	"github.com/mindersec/minder/internal/engine/interfaces"
)

// Plan renders the pull request (title, body, branch and file changes) and
// diffs each file against the ingested checkout, without pushing anything.
// It only reads: the ingested clone and the list of open pull requests.
func (r *Remediator) Plan(
	ctx context.Context, ent proto.Message, params interfaces.ActionsParams,
) (*plan.Plan, error) {
	p, err := r.getParamsForPRRemediation(ctx, ent, params, nil)
	if err != nil {
		return nil, fmt.Errorf("cannot get PR remediation params: %w", err)
	}
	rendered, err := r.renderPRParams(ctx, ent, params, *p)
	if err != nil {
		return nil, fmt.Errorf("cannot render PR remediation: %w", err)
	}

	repo, err := git.Open(rendered.ingested.Storer, rendered.ingested.Fs)
	if err != nil {
		return nil, fmt.Errorf("cannot open ingested repo: %w", err)
	}
	head, err := repo.Head()
	if err != nil {
		return nil, fmt.Errorf("cannot get HEAD: %w", err)
	}
	headCommit, err := repo.CommitObject(head.Hash())
	if err != nil {
		return nil, fmt.Errorf("cannot read HEAD commit: %w", err)
	}
	tree, err := headCommit.Tree()
	if err != nil {
		return nil, fmt.Errorf("cannot read HEAD tree: %w", err)
	}

	out := &plan.Plan{Version: plan.Version, Remediation: RemediateType, Steps: []plan.Step{}}

	if n := getPRNumberFromBranch(ctx, r.ghCli, p.repo, rendered.branch); n != 0 {
		out.Note = fmt.Sprintf("pull request #%d is already open from branch %s", n, rendered.branch)
		return out, nil
	}

	// modifyFs writes into the ingested worktree; HEAD's tree is untouched,
	// so it is still the "before" side of each diff.
	entries, err := rendered.modifier.modifyFs()
	if err != nil {
		return nil, fmt.Errorf("cannot compute file changes: %w", err)
	}

	files := make([]plan.FileChange, 0, len(entries))
	for _, e := range entries {
		path := strings.TrimPrefix(e.Path, "/")
		before, existed := "", false
		if f, err := tree.File(path); err == nil {
			if before, err = f.Contents(); err != nil {
				return nil, fmt.Errorf("cannot read %s at HEAD: %w", path, err)
			}
			existed = true
		}
		if e.Delete && !existed || !e.Delete && existed && before == e.Content {
			continue
		}
		fc := plan.FileChange{Path: path, Mode: e.Mode, Delete: e.Delete}
		after := e.Content
		if e.Delete {
			after = ""
		} else {
			fc.Content = e.Content
		}
		if fc.Diff, err = unifiedDiff(path, before, after, existed, !e.Delete); err != nil {
			return nil, err
		}
		files = append(files, fc)
	}
	if len(files) == 0 {
		out.Note = "the rendered files already match the repository"
		return out, nil
	}

	base := head.Name().Short()
	if base == "" || base == "HEAD" {
		base = p.repo.GetDefaultBranch()
	}
	out.Requires = plan.GitHubPermissionsForPullRequest(files)
	out.Steps = append(out.Steps, plan.Step{PullRequest: &plan.PullRequestStep{
		Owner:      p.repo.GetOwner(),
		Repo:       p.repo.GetName(),
		Base:       base,
		Branch:     rendered.branch,
		BaseCommit: head.Hash().String(),
		Title:      rendered.title,
		Body:       rendered.body,
		Files:      files,
	}})
	return out, nil
}

func unifiedDiff(path, before, after string, existed, exists bool) (string, error) {
	from, to := "a/"+path, "b/"+path
	if !existed {
		from = "/dev/null"
	}
	if !exists {
		to = "/dev/null"
	}
	d, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
		A:        splitLines(before),
		B:        splitLines(after),
		FromFile: from,
		ToFile:   to,
		Context:  3,
	})
	if err != nil {
		return "", fmt.Errorf("cannot diff %s: %w", path, err)
	}
	return d, nil
}

// splitLines is difflib.SplitLines, except an empty file has no lines.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return difflib.SplitLines(s)
}
