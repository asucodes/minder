// SPDX-FileCopyrightText: Copyright 2026 The Minder Authors
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/go-github/v63/github"
	"github.com/rs/zerolog"

	engerrors "github.com/mindersec/minder/pkg/engine/errors"
	provifv1 "github.com/mindersec/minder/pkg/providers/v1"
)

// ErrStale is returned when the repository changed after the plan was made.
var ErrStale = errors.New("plan is stale")

// Execute runs every step of the plan in order and returns a one-line
// summary of each step it completed.
func Execute(ctx context.Context, cli provifv1.REST, p *Plan) ([]string, error) {
	if p.Version != Version {
		return nil, fmt.Errorf("unsupported plan version %d", p.Version)
	}
	done := make([]string, 0, len(p.Steps))
	for i, s := range p.Steps {
		var err error
		switch {
		case s.HTTP != nil:
			if err = ExecuteHTTP(ctx, cli, s.HTTP); err == nil {
				done = append(done, fmt.Sprintf("%s %s", strings.ToUpper(s.HTTP.Method), s.HTTP.Endpoint))
			}
		case s.PullRequest != nil:
			var n int
			if n, err = ExecutePullRequest(ctx, cli, s.PullRequest); err == nil {
				done = append(done, fmt.Sprintf("opened pull request #%d on %s/%s",
					n, s.PullRequest.Owner, s.PullRequest.Repo))
			}
		default:
			err = errors.New("empty step")
		}
		if err != nil {
			return done, fmt.Errorf("step %d: %w", i+1, err)
		}
	}
	return done, nil
}

// ExecuteHTTP makes one rendered REST call. The server-side rest remediator
// uses this too, so a plan and a live remediation send the same request.
func ExecuteHTTP(ctx context.Context, cli provifv1.REST, s *HTTPStep) error {
	// create an empty map, not a nil map to avoid passing nil to NewRequest
	bodyJSON := make(map[string]any)
	if len(s.Body) > 0 {
		if err := json.Unmarshal([]byte(s.Body), &bodyJSON); err != nil {
			return fmt.Errorf("cannot unmarshal body: %w", err)
		}
	}
	_, err := doJSON(ctx, cli, strings.ToUpper(s.Method), s.Endpoint, bodyJSON, nil)
	return err
}

// ExecutePullRequest creates the branch and pull request described by s
// through the Git Data API. It needs contents:write (plus workflows:write for
// files under .github/workflows) and pull_requests:write, and nothing else.
func ExecutePullRequest(ctx context.Context, cli provifv1.REST, s *PullRequestStep) (int, error) {
	repo := fmt.Sprintf("repos/%s/%s", url.PathEscape(s.Owner), url.PathEscape(s.Repo))

	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if _, err := doJSON(ctx, cli, http.MethodGet, repo+"/git/ref/heads/"+s.Base, nil, &ref); err != nil {
		return 0, fmt.Errorf("cannot read base branch: %w", err)
	}
	if ref.Object.SHA != s.BaseCommit {
		return 0, fmt.Errorf("%w: %s moved from %s to %s, plan again",
			ErrStale, s.Base, short(s.BaseCommit), short(ref.Object.SHA))
	}

	var commit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if _, err := doJSON(ctx, cli, http.MethodGet, repo+"/git/commits/"+s.BaseCommit, nil, &commit); err != nil {
		return 0, fmt.Errorf("cannot read base commit: %w", err)
	}

	entries := make([]map[string]any, 0, len(s.Files))
	for _, f := range s.Files {
		e := map[string]any{"path": f.Path, "mode": modeOrDefault(f.Mode), "type": "blob"}
		if f.Delete {
			e["sha"] = nil
		} else {
			e["content"] = f.Content
		}
		entries = append(entries, e)
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if _, err := doJSON(ctx, cli, http.MethodPost, repo+"/git/trees",
		map[string]any{"base_tree": commit.Tree.SHA, "tree": entries}, &tree); err != nil {
		return 0, fmt.Errorf("cannot create tree: %w", err)
	}

	var newCommit struct {
		SHA string `json:"sha"`
	}
	if _, err := doJSON(ctx, cli, http.MethodPost, repo+"/git/commits",
		map[string]any{"message": s.Title, "tree": tree.SHA, "parents": []string{s.BaseCommit}}, &newCommit); err != nil {
		return 0, fmt.Errorf("cannot create commit: %w", err)
	}

	if _, err := doJSON(ctx, cli, http.MethodPost, repo+"/git/refs",
		map[string]any{"ref": "refs/heads/" + s.Branch, "sha": newCommit.SHA}, nil); err != nil {
		return 0, fmt.Errorf("cannot create branch %s: %w", s.Branch, err)
	}

	var pr struct {
		Number int `json:"number"`
	}
	if _, err := doJSON(ctx, cli, http.MethodPost, repo+"/pulls",
		map[string]any{"title": s.Title, "body": s.Body, "head": s.Branch, "base": s.Base}, &pr); err != nil {
		return 0, fmt.Errorf("cannot open pull request: %w", err)
	}
	return pr.Number, nil
}

func modeOrDefault(m string) string {
	if m == "" {
		return "100644"
	}
	return m
}

// doJSON sends a request and decodes a JSON response into out, if out is set.
func doJSON(ctx context.Context, cli provifv1.REST, method, endpoint string, body, out any) (int, error) {
	req, err := cli.NewRequest(method, endpoint, body)
	if err != nil {
		return 0, fmt.Errorf("cannot create request: %w", err)
	}
	resp, err := cli.Do(ctx, req)
	if resp != nil {
		defer func() {
			if cerr := resp.Body.Close(); cerr != nil {
				zerolog.Ctx(ctx).Error().Err(cerr).Msg("cannot close response body")
			}
		}()
	}
	if err != nil {
		var respErr *github.ErrorResponse
		if errors.As(err, &respErr) {
			zerolog.Ctx(ctx).Error().Msgf("Error message: %v", respErr.Message)
			for _, e := range respErr.Errors {
				zerolog.Ctx(ctx).Error().Msgf("Field: %s, Message: %s", e.Field, e.Message)
			}
		}
		return 0, fmt.Errorf("cannot make request: %w", err)
	}
	// Some providers (the generic REST and GitLab clients) pass non-2xx
	// responses through without an error - translate the status into a
	// failure here.
	if httpErr := engerrors.HTTPErrorCodeToErr(resp.StatusCode); httpErr != nil {
		return resp.StatusCode, engerrors.NewErrActionFailed("remediation failed: HTTP status %d: %s", resp.StatusCode, httpErr)
	}
	if out != nil {
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return resp.StatusCode, fmt.Errorf("cannot read response: %w", err)
		}
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, fmt.Errorf("cannot decode response: %w", err)
		}
	}
	return resp.StatusCode, nil
}
