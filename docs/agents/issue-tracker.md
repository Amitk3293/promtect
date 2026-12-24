# Issue tracker: GitHub

Issues and specs for this repo live as GitHub issues. Use the `gh-personal` CLI for all operations. That is the maintainer's name for `gh`; everybody else uses plain `gh`.

## Conventions

- **Create an issue**: `gh-personal issue create --title "..." --body "..."`. Use a heredoc for multi-line bodies.
- **Read an issue**: `gh-personal issue view <number> --json number,title,body,labels,comments`.
- **List issues**: `gh-personal issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'` with appropriate `--label` and `--state` filters.
- **Make an issue a sub-issue of a parent**: `gh-personal issue create --parent <parent> ...`, or `gh-personal issue edit <parent> --add-sub-issue <child>` afterwards (`gh` 2.94+). Older `gh`: `gh-personal api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>` (database id, as in **Blocking** below). Without sub-issues, put `Part of #<parent>` at the top of the child body.
- **Blocking**: GitHub's **native issue dependencies**, the canonical, UI-visible representation. Add an edge with `gh-personal issue create --blocked-by <n>,<n> ...` or `gh-personal issue edit <child> --add-blocked-by <blocker>` (`gh` 2.94+). Older `gh`: `gh-personal api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`, where `<blocker-db-id>` is the blocker's numeric **database id** (`gh-personal api repos/<owner>/<repo>/issues/<n> --jq .id`, _not_ the `#number` or `node_id`). Where dependencies aren't available, fall back to a `Blocked by: #<n>, #<n>` line at the top of the child body. A ticket is unblocked when every blocker is closed.
- **Count open blockers**: `gh-personal api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by` (open blockers only; 0 means startable). `gh-personal issue view <n> --json blockedBy` also lists closed blockers, so filter it: `--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`.
- **Comment on an issue**: `gh-personal issue comment <number> --body "..."`
- **Apply / remove labels**: `gh-personal issue edit <number> --add-label "..."` / `--remove-label "..."`
- **Close**: post the explanation with `gh-personal issue comment <number> --body "..."`, then `gh-personal issue close <number>`. On an already-closed issue, `gh-personal issue close --comment` drops the comment and still exits 0.

- **A spec is not a ticket.** An open `ready-for-agent` issue with sub-issues is a spec, not a ticket. Build only issues without sub-issues and without open blockers.
- **Close a ticket after its pull request is merged.** Task pull requests go into `staging`, and GitHub's `Closes #<n>` works only for the default branch (`main`). So comment "Landed in <commit>" and close the ticket by hand.
- **This tracker is public.** No secret, no customer, nothing commercial, and no unfixed security hole in an issue: [SECURITY.md](../../SECURITY.md) says where a hole is reported.

Infer the repo from `git remote -v`; `gh-personal` does this automatically when run inside a clone.

File issues only into the user's own repo. Never file into `mattpocock/skills` (the repo these skills come from) unless the user owns it. In a fork, `gh` can default to the upstream parent, so before the first `gh-personal issue create` of a session, check the target with `gh-personal repo view --json nameWithOwner` and confirm it with the user if it is not their repo.

## Pull requests as a triage surface

**PRs as a request surface: no.** _(Set to `yes` if this repo treats external PRs as feature requests; `/triage` reads this flag.)_

When set to `yes`, PRs run through the same labels and states as issues, using the `gh-personal pr` equivalents:

- **Read a PR**: `gh-personal pr view <number>`, then `gh-personal pr view <number> --comments` (off a TTY, `--comments` prints only the comments, not the body), and `gh-personal pr diff <number>` for the diff.
- **List external PRs for triage**: `gh-personal api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`.
- **Comment / label / close**: `gh-personal pr comment`, `gh-personal pr edit --add-label`/`--remove-label`, `gh-personal pr close`.

GitHub shares one number space across issues and PRs, so a bare `#42` may be either: resolve with `gh-personal pr view 42` and fall back to `gh-personal issue view 42`.

## When a skill says "publish to the issue tracker"

Create a GitHub issue.

## When a skill says "fetch the relevant ticket"

Read it as in **Read an issue** above.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a single issue with **child** issues as tickets.

- **Map**: a single issue labelled `wayfinder:map`, holding the Notes / Decisions-so-far / Fog body. `gh-personal issue create --label wayfinder:map`.
- **Child ticket**: an issue linked to the map as a GitHub sub-issue (see **Make an issue a sub-issue of a parent**). Where sub-issues aren't enabled, add the child to a task list in the map body and put `Part of #<map>` at the top of the child body. Labels: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Once claimed, the ticket is assigned to the driving dev.
- **Blocking**: see **Blocking** under Conventions.
- **Frontier query**: list the map's open sub-issues with no assignee and no open blocker, in map order; the first wins. `gh-personal api --paginate repos/{owner}/{repo}/issues/<map>/sub_issues --jq '.[] | select(.state == "open" and (.assignees | length) == 0 and .issue_dependencies_summary.blocked_by == 0) | "#\(.number) \(.title)"'`. Without sub-issues, read the children from the map's task list instead, and drop any with an assignee or an open issue in its `Blocked by` line.
- **Claim**: `gh-personal issue edit <n> --add-assignee @me`, the session's first write.
- **Resolve**: `gh-personal issue comment <n> --body "<answer>"`, then `gh-personal issue close <n>`, then add a context pointer (gist + link) under the map's `## Decisions so far` heading.
