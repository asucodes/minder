// SPDX-FileCopyrightText: Copyright 2026 The Minder Authors
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	provifv1 "github.com/mindersec/minder/pkg/providers/v1"
)

type call struct {
	method, path string
	body         map[string]any
}

// fakeREST records requests and answers from a table keyed by "METHOD path".
type fakeREST struct {
	provifv1.Provider
	calls     []call
	responses map[string]string
}

func (*fakeREST) GetBaseURL() string { return "https://api.example.com/" }

func (*fakeREST) NewRequest(method, url string, body any) (*http.Request, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	return http.NewRequest(method, "https://api.example.com/"+strings.TrimPrefix(url, "/"), r)
}

func (f *fakeREST) Do(_ context.Context, req *http.Request) (*http.Response, error) {
	c := call{method: req.Method, path: req.URL.Path}
	if req.Body != nil {
		_ = json.NewDecoder(req.Body).Decode(&c.body)
	}
	f.calls = append(f.calls, c)
	resp, ok := f.responses[req.Method+" "+req.URL.Path]
	status := http.StatusOK
	if !ok {
		resp, status = `{"message":"Not Found"}`, http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(resp))}, nil
}

func TestExecuteHTTP(t *testing.T) {
	t.Parallel()
	f := &fakeREST{responses: map[string]string{"PATCH /repos/o/r": `{}`}}
	err := ExecuteHTTP(context.Background(), f, &HTTPStep{
		Method: "patch", Endpoint: "/repos/o/r", Body: `{"delete_branch_on_merge": true}`,
	})
	require.NoError(t, err)
	require.Len(t, f.calls, 1)
	assert.Equal(t, "PATCH", f.calls[0].method)
	assert.Equal(t, map[string]any{"delete_branch_on_merge": true}, f.calls[0].body)
}

func TestExecuteHTTPFailsOnErrorStatus(t *testing.T) {
	t.Parallel()
	f := &fakeREST{responses: map[string]string{}}
	err := ExecuteHTTP(context.Background(), f, &HTTPStep{Method: "PUT", Endpoint: "/repos/o/r/x"})
	require.Error(t, err)
}

func prStep() *PullRequestStep {
	return &PullRequestStep{
		Owner: "o", Repo: "r", Base: "main", Branch: "minder_fix", BaseCommit: "base123",
		Title: "Fix", Body: "Body",
		Files: []FileChange{
			{Path: ".github/dependabot.yml", Mode: "100644", Content: "version: 2\n"},
			{Path: "old.txt", Delete: true},
		},
	}
}

func TestExecutePullRequest(t *testing.T) {
	t.Parallel()
	f := &fakeREST{responses: map[string]string{
		"GET /repos/o/r/git/ref/heads/main":  `{"object":{"sha":"base123"}}`,
		"GET /repos/o/r/git/commits/base123": `{"tree":{"sha":"tree0"}}`,
		"POST /repos/o/r/git/trees":          `{"sha":"tree1"}`,
		"POST /repos/o/r/git/commits":        `{"sha":"commit1"}`,
		"POST /repos/o/r/git/refs":           `{}`,
		"POST /repos/o/r/pulls":              `{"number":42}`,
	}}
	n, err := ExecutePullRequest(context.Background(), f, prStep())
	require.NoError(t, err)
	assert.Equal(t, 42, n)
	require.Len(t, f.calls, 6)

	tree := f.calls[2].body
	assert.Equal(t, "tree0", tree["base_tree"])
	entries := tree["tree"].([]any)
	assert.Equal(t, "version: 2\n", entries[0].(map[string]any)["content"])
	del := entries[1].(map[string]any)
	assert.Contains(t, del, "sha")
	assert.Nil(t, del["sha"], "a nil sha deletes the file")

	assert.Equal(t, []any{"base123"}, f.calls[3].body["parents"])
	assert.Equal(t, "refs/heads/minder_fix", f.calls[4].body["ref"])
	assert.Equal(t, "minder_fix", f.calls[5].body["head"])
	assert.Equal(t, "main", f.calls[5].body["base"])
}

func TestExecuteReportsSteps(t *testing.T) {
	t.Parallel()
	f := &fakeREST{responses: map[string]string{"PATCH /repos/o/r": `{}`}}
	done, err := Execute(context.Background(), f, &Plan{Version: Version, Steps: []Step{
		{HTTP: &HTTPStep{Method: "patch", Endpoint: "/repos/o/r"}},
		{HTTP: &HTTPStep{Method: "PUT", Endpoint: "/repos/o/r/missing"}},
	}})
	require.Error(t, err)
	assert.Equal(t, []string{"PATCH /repos/o/r"}, done, "reports what ran before the failure")
}

func TestExecutePullRequestRefusesStalePlan(t *testing.T) {
	t.Parallel()
	f := &fakeREST{responses: map[string]string{
		"GET /repos/o/r/git/ref/heads/main": `{"object":{"sha":"moved456"}}`,
	}}
	_, err := ExecutePullRequest(context.Background(), f, prStep())
	require.True(t, errors.Is(err, ErrStale), "got %v", err)
	assert.Len(t, f.calls, 1, "nothing is written when the plan is stale")
}

func TestExecuteRejectsUnknownVersion(t *testing.T) {
	t.Parallel()
	_, err := Execute(context.Background(), &fakeREST{}, &Plan{Version: 99})
	require.Error(t, err)
}

func TestGitHubPermissions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		method, endpoint string
		want             []string
	}{
		{"PATCH", "/repos/o/r", []string{"administration:write"}},
		{"PUT", "/repos/o/r/actions/permissions/workflow", []string{"administration:write"}},
		{"PUT", "repos/o/r/branches/main/protection", []string{"administration:write"}},
		{"POST", "/repos/o/r/issues", []string{"issues:write"}},
		{"GET", "/repos/o/r", nil},
		{"POST", "/orgs/o/hooks", []string{"unknown"}},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, GitHubPermissionsForHTTP(tt.method, tt.endpoint), tt.method+" "+tt.endpoint)
	}

	assert.Equal(t, []string{"contents:write", "pull_requests:write"},
		GitHubPermissionsForPullRequest([]FileChange{{Path: ".github/dependabot.yml"}}))
	assert.Equal(t, []string{"contents:write", "pull_requests:write", "workflows:write"},
		GitHubPermissionsForPullRequest([]FileChange{{Path: ".github/workflows/ci.yml"}}))
}
