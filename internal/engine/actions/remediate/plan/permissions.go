// SPDX-FileCopyrightText: Copyright 2026 The Minder Authors
// SPDX-License-Identifier: Apache-2.0

package plan

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// githubWritePermissions maps the write endpoints used by Minder's published
// rule types to GitHub fine-grained token permissions. Source: GitHub's
// fine-grained-pat-permissions data (github/docs, API version 2022-11-28).
var githubWritePermissions = []struct {
	path *regexp.Regexp
	perm string
}{
	{regexp.MustCompile(`^/?repos/[^/]+/[^/]+/?$`), "administration:write"},
	{regexp.MustCompile(`^/?repos/[^/]+/[^/]+/actions/permissions(/.*)?$`), "administration:write"},
	{regexp.MustCompile(`^/?repos/[^/]+/[^/]+/branches/[^/]+/protection(/.*)?$`), "administration:write"},
	{regexp.MustCompile(`^/?repos/[^/]+/[^/]+/issues(/.*)?$`), "issues:write"},
	{regexp.MustCompile(`^/?repos/[^/]+/[^/]+/pulls(/.*)?$`), "pull_requests:write"},
}

// GitHubPermissionsForHTTP returns the fine-grained permission a GitHub REST
// write needs, or "unknown" if the endpoint is not in the table.
func GitHubPermissionsForHTTP(method, endpoint string) []string {
	if strings.EqualFold(method, http.MethodGet) {
		return nil
	}
	path := endpoint
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, p := range githubWritePermissions {
		if p.path.MatchString(path) {
			return []string{p.perm}
		}
	}
	return []string{"unknown"}
}

// GitHubPermissionsForPullRequest returns what pushing these files and
// opening a pull request needs.
func GitHubPermissionsForPullRequest(files []FileChange) []string {
	perms := []string{"contents:write", "pull_requests:write"}
	for _, f := range files {
		if strings.HasPrefix(strings.TrimPrefix(f.Path, "/"), ".github/workflows/") {
			perms = append(perms, "workflows:write")
			break
		}
	}
	slices.Sort(perms)
	return perms
}
