<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Part of SKILL.md (derived from getsentry/skills, skills/security-review,
     Apache-2.0, with changes), moved here verbatim so SKILL.md stays within the
     read limits of Codex and Opencode. SKILL.md says when to read this file. -->
# security-sieve: running and reading the scanners

Read at Step 3, before the scanner run. SKILL.md keeps the command, the
summary block and the two rules that hold for the whole review.

**Run it in the background where the assistant can.** It needs no input from
the review, and the model reads code meanwhile. In Claude Code start it right
after Step 0 with `run_in_background`, go on with Steps 1, 2 and 4, and read
its output when it finishes. Where there is no background run (Codex,
Opencode), run it here. Measured on a .NET repository of 1890 commits: 61 s of
scanners, hidden behind the hunt.

Note the printed `out=` path and write it literally into any later command;
each tool call may start a new shell. **Never pass the path through a fixed
file** such as `/tmp/out_path`: two reviews on one machine overwrite each
other's, and one reads the other's scanner output — measured. Detail for a
file worth a look, still without values:

```bash
out=<scratch dir>
jq -c '.[] | select(.File == "<file>") | {RuleID, File, StartLine, Commit}' "$out/gl-git.json"
jq -c 'walk(if type == "object" then del(.lines, .Code) else . end) | .results[]
       | select(.path == "<file>") | {rule: .check_id, line: .start.line}' "$out/semgrep.json"
```

No bash shell: the script cannot run; see below.

| Tool | Finds |
|------|-------|
| `trufflehog`, `gitleaks` | secrets in every commit (`git` mode) and in files not committed yet (`filesystem` / `dir` mode) |
| `semgrep` | code patterns, many languages |
| `osv-scanner` | known-vulnerable dependencies |
| `trivy` | dependencies, IaC |
| `checkov` | Terraform, Kubernetes, Dockerfile, CI |

Rules for these runs:

- **No `jq`, no `trufflehog`.** Without `jq` there is no safe way to read
  `trufflehog` output, so skip it and write "trufflehog skipped: jq not
  installed" in the report. `gitleaks` with `--redact` is safe to read
  directly: `Read` its JSON files.
- **History and working tree are separate runs.** The `git` modes see commits
  only; a key in an untracked or staged file is invisible to them. Run both
  rows of each tool. History belongs to a repository, not to the target:
  `scan.sh` scans the history of the repository holding the target, kept to
  the target's paths when it is a subdirectory, and, when the target is a
  directory holding several repositories, each one's history labelled with
  its directory. Only a tree with no `.git` at all gets no history run —
  `gitleaks git` there prints "no leaks found" with exit 0 after scanning 0
  commits, which is not evidence of anything — and the summary says so.
- **Read `semgrep` and `trivy` JSON without its source quotes.** Both copy the
  matched source lines into their output (`extra.lines`, `Code`), and such a
  line can hold a secret. Read them through
  `jq -c 'walk(if type == "object" then del(.lines, .Code) else . end)'`,
  which removes those fields wherever they are; without `jq`, skip both tools.
- **Check the size before reading** (`wc -c`). Over ~20 KB, read the parts
  that name a rule, a file and a line. `checkov` runs with
  `-o cli --compact`: its JSON is about seven times larger for the same
  findings.
- `trivy` and `checkov` run without their secret scanners: secrets are the
  job of the two tools above. `trivy` output would carry the values;
  `checkov` only repeats their hits and takes longer.
- **A non-zero exit means findings, not a failure.** `gitleaks` exits 1 when it
  finds a leak. Run the commands one by one or joined with `;`, never with
  `&&` or under `set -e`, and judge a run by its output file, not its status.
- **An empty output file is not "nothing found" until its log says so.**
  Read the tool's `.log` for `"level":"error"` or a usage message. A failed
  run is named in "Tools run" as failed, and the secrets lines of the summary
  say which tool actually covered history — "scanned by gitleaks only".
- **A JWT hit is checked by its expiry.** Read only the payload's `exp` — the
  token never reaches the screen:
  `jq -c 'select(.DetectorName == "JWT") | {file: .SourceMetadata.Data[].file, line: .SourceMetadata.Data[].line, exp: (.Raw | split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | @base64d | fromjson | .exp | todate)}' "$out/th-git.ndjson"`.
  An expired token is dropped; the key that signed it is a finding of its own
  if it is in the repository.
- A host's own redaction hook may mask ordinary code in tool output. If a
  decision depends on a masked line of code, read that line again from the
  file — never a line of a configuration file (the configuration-file rule in SKILL.md, Step 3).

**No bash, no scanners.** The commands in Step 3 and in this file are bash. On Windows they run in
Git Bash; where the assistant has only PowerShell, skip this step and write
"Basic review: no scanners (no bash shell)" in the report summary, together
with "Secrets in git history: NOT scanned".

**The secret scanners matter most.** `trufflehog` and `gitleaks` are the only
way the review sees git history: a key deleted three commits ago is invisible
to reading the current files. When neither is installed, say so in the report
summary — "Secrets in git history: NOT scanned" — and recommend installing
them; never let an empty secrets section read as "no secrets".

Three of these talk to the network. `semgrep` downloads its registry rules.
`osv-scanner` runs offline against a database it downloads — about 200 MB
per ecosystem the first time, into the user cache directory (`~/.cache/osv-scalibr` on Linux,
`~/Library/Caches/osv-scalibr` on macOS), checked against the server's
checksum on every run and downloaded again when it changed — so no package
name or version leaves the machine; say so when the user asks why the first
run is slow. `trufflehog` without `--no-verification` sends every key it finds to the
provider's API to test it — ask the user before turning verification on.

Each tool's flags change between versions; on an error, read its `--help`
instead of guessing. A tool that is missing, or still fails after that, is
skipped: the review goes on without it, and the report's "Tools run" line
names only the tools that produced output.
