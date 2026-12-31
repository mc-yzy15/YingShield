# GitHub issue tracker

Issues and specs for this repo live as GitHub issues. Use the `gh` CLI for all operations.

## Conventions

- Create an issue with `gh issue create --title "..." --body "..."`. Use a heredoc for multi-line bodies.
- Read an issue with `gh issue view <number> --json number,title,body,labels,comments`.
- List issues with `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'`. Add appropriate `--label` and `--state` filters.
- Make an issue a sub-issue of a parent with `gh issue create --parent <parent> ...`, or run `gh issue edit <parent> --add-sub-issue <child>` afterwards with `gh` 2.94 or newer. On older versions, use `gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>`. The database ID is used here. Without sub-issues, put `Part of #<parent>` at the top of the child body.
- Use GitHub's native issue dependencies as the canonical, UI-visible representation of blockers. Add an edge with `gh issue create --blocked-by <n>,<n> ...` or `gh issue edit <child> --add-blocked-by <blocker>` with `gh` 2.94 or newer. On older versions, use `gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`. The blocker database ID is numeric and can be read with `gh api repos/<owner>/<repo>/issues/<n> --jq .id`. Do not use the issue number or `node_id`. If dependencies are unavailable, add a `Blocked by: #<n>, #<n>` line at the top of the child body. A ticket is unblocked when every blocker is closed.
- Count open blockers with `gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by`. This returns open blockers only, and 0 means the issue can start. `gh issue view <n> --json blockedBy` also lists closed blockers, so filter them with `--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`.
- Comment on an issue with `gh issue comment <number> --body "..."`.
- Apply or remove labels with `gh issue edit <number> --add-label "..."` or `--remove-label "..."`.
- Close an issue after posting an explanation with `gh issue comment <number> --body "..."`, then run `gh issue close <number>`. On an already-closed issue, `gh issue close --comment` drops the comment and still exits 0.

Infer the repo from `git remote -v`. The `gh` CLI does this automatically inside a clone.

File issues only into the user's own repo. Never file into `mattpocock/skills` unless the user owns it. In a fork, `gh` can default to the upstream parent. Before the first `gh issue create` in a session, check the target with `gh repo view --json nameWithOwner` and confirm it with the user if it is not their repo.

## Pull requests as a triage surface

**PRs as a request surface: no.** Set this to `yes` if this repo treats external PRs as feature requests. `/triage` reads this flag.

When set to `yes`, PRs use the same labels and states as issues, with the `gh pr` equivalents.

- Read a PR with `gh pr view <number>`, then `gh pr view <number> --comments`. Off a TTY, `--comments` prints only the comments, not the body. Read the diff with `gh pr diff <number>`.
- List external PRs for triage with `gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`.
- Comment, label, or close with `gh pr comment`, `gh pr edit --add-label` or `--remove-label`, and `gh pr close`.

GitHub shares one number space across issues and PRs. A bare `#42` may refer to either. Resolve it with `gh pr view 42` and fall back to `gh issue view 42`.

## Publishing and fetching

When a skill says to publish to the issue tracker, create a GitHub issue.

When a skill says to fetch the relevant ticket, read it as described under **Conventions**.

## Wayfinding operations

Used by `/wayfinder`. The map is a single issue with label `wayfinder:map`, holding the Notes, Decisions-so-far, and Fog body. Create it with `gh issue create --label wayfinder:map`.

A child ticket is an issue linked to the map as a GitHub sub-issue. See **Conventions** for sub-issue commands. Where sub-issues are unavailable, add the child to a task list in the map body and put `Part of #<map>` at the top of the child body. Use labels `wayfinder:<type>` where type is `research`, `prototype`, `grilling`, or `task`. Once claimed, assign the ticket to the driving dev.

For blocking, see **Conventions**.

To find the frontier, list the map's open sub-issues with no assignee and no open blocker, in map order. The first one wins. Use `gh api --paginate repos/{owner}/{repo}/issues/<map>/sub_issues --jq '.[] | select(.state == "open" and (.assignees | length) == 0 and .issue_dependencies_summary.blocked_by == 0) | "#\(.number) \(.title)"'`. Without sub-issues, read the children from the map's task list and drop any with an assignee or an open issue in their `Blocked by` line.

Claim an issue with `gh issue edit <n> --add-assignee @me`. This is the session's first write.

Resolve an issue with `gh issue comment <n> --body "<answer>"`, then `gh issue close <n>`, then add a context pointer under the map's `## Decisions so far` heading.
