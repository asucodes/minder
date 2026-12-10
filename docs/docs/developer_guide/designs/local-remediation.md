# Local remediation: notes and prototype

Notes from looking into local remediation, plus a prototype on this branch.

## Findings

**1. Most remediations need `administration:write`.** I mapped every remediation in [minder-rules-and-profiles](https://github.com/mindersec/minder-rules-and-profiles) (bfe1b8c) to GitHub fine-grained token permissions, using GitHub's [permission data](https://github.com/github/docs/blob/main/src/github-apps/data/fpt-2022-11-28/fine-grained-pat-permissions.json).

| Remediation | Rules | Plan (reads) | Apply (writes) |
|---|---|---|---|
| `gh_branch_protection` | 14 | administration:read | administration:write |
| `rest` | 8 | administration:read or metadata:read | administration:write |
| `pull_request`, files under `.github/workflows/` | 7 | contents:read, pull_requests:read | contents:write, workflows:write, pull_requests:write |
| `pull_request`, other files | 1 | contents:read, pull_requests:read | contents:write, pull_requests:write |

`administration:write` also allows deleting the repository and adding collaborators. So a user's own token isn't much narrower than the GitHub App's. What local remediation does change:
- the user holds the token;
- the user can review the exact change first;
- planning only reads, so only apply needs write access.

**2. Dry run isn't usable as a preview.**
- `pull_request` dry run panics at info log level (#7271), and at mindev's default level it prints nothing.
- Dry run is separate code from `run`, so it can drift (#7276).

**3. The API already returns rule outputs** (`include_outputs`, #6255), so an external tool can get what the templates need. Two gaps remain:
- `.Entity` is the provider's protobuf, and a client would have to rebuild exactly that shape.
- `pull_request` needs a clone of the repository.

## Prototype

Each remediator renders once into a plan. The server and the local tool run the same executor.

```go
type Planner interface {
    Plan(ctx, entity, params) (*plan.Plan, error) // reads only
}
func Execute(ctx, client, *plan.Plan) ([]string, error) // writes only
```

A plan is JSON holding:
- the steps: HTTP calls, or a pull request with file contents and diffs;
- the permissions it needs;
- for pull requests, the base commit it was computed from.

```
mindev ruletype test -r RULE -e ENTITY -p PROFILE --plan-out plan.json
mindev ruletype apply -f plan.json
```

What changed:
- **`rest`:** `Do` and `Plan` share one `render()`, and `Do` sends the request through `plan.ExecuteHTTP`. The existing tests pass unchanged.
- **`pull_request`:** `Plan` diffs the rendered files against the ingested checkout. Apply uses the Git Data API and refuses to run if the base branch has moved.

Tested on asucodes/zarf-airgap-osv:
- `delete_branch_on_merge` changed as planned.
- A plan with an old base commit was refused before any write.
- [PR #1](https://github.com/asucodes/zarf-airgap-osv/pull/1) was opened, and its file matches the plan byte for byte.
- Planning again found nothing to do.

Not done:
- `gh_branch_protection` and `issue` don't produce plans yet.
- The server's `pull_request` path still pushes with go-git.
- The entity comes from a local file, not the API.
- Not yet tried with a fine-grained token limited to the listed permissions.

## Open questions

1. Should local remediation be opt-in per profile, or should a profile be able to say "plans only"?
2. Should plans stay client-side, or become an API resource (for example, "waiting for approval")?
3. Should rule types declare the permissions their remediation needs, so lint can flag `administration:write` and `workflows:write`?
4. Should the server also move `pull_request` to the Git Data API? It needs no clone on apply and no `emails:read`, but it changes server behaviour.
