<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Part of SKILL.md (derived from getsentry/skills, skills/security-review,
     Apache-2.0, with changes), moved here verbatim so SKILL.md stays within the
     read limits of Codex and Opencode. SKILL.md says when to read this file. -->
# security-sieve: scope, diff mode, parts mode, merging

## Scope for a repository above 500 files

The scope options, recommended first:

| Option | What it means |
|--------|---------------|
| In parts, with a map | every module gets its own pass; see "Parts mode" below |
| Selected modules | the user picks from the largest ones — list them by file count |
| Whole repository at once | one pass; the model chooses what to read |
| Only the branch's changes | diff mode |

**For important code, advise two separate reviews**, after the options and
in words a person who has not read this skill understands — advice, not an
option. In English:

```
For important code: run two separate reviews of the same repository, one
"whole repository at once" and one "in parts", then ask to merge the two
reports. On 3888 Java files they confirmed 17 and 16 vulnerabilities, about
25 different ones together, for 60 minutes and USD 99. Each found holes the
other missed.
```

Do not run both in one review. Tried on the same code, one run
doing both cost USD 80 and confirmed 6: the two searches found more
candidates than one session could refute, and 20 were left unverified —
among them injections the separate runs had confirmed.

For the second option, list the modules `modules.sh` printed, largest first,
as they are; a build's own modules (`pom.xml`, `build.gradle`, `*.csproj`,
`package.json`, `go.mod` directories) may name them better. Never offer a
group of more than 500 files: a prose rule gave "src 3599" and "server 3473",
which narrow nothing. At 500 files or below, ask no scope question: a review
of that size reads most of the code anyway.

## Diff mode

**Diff mode.** Find the base, then read every change against it:

```bash
base=""
for ref in origin/HEAD origin/main origin/master main master trunk develop; do
    git rev-parse -q --verify "$ref" >/dev/null || continue
    base=$(git merge-base HEAD "$ref") && [ "$base" != "$(git rev-parse HEAD)" ] && break
    base=""
done
echo "base=${base:-NONE}"
git log --oneline "$base"..HEAD                 # what the branch is
git diff --name-only "$base"...HEAD             # committed changes
git diff HEAD --name-only                       # changed, not committed yet
git ls-files --others --exclude-standard        # new files, not tracked yet
```

- `base=NONE` — no default branch was found, or HEAD **is** the default
  branch. Do not run the range commands: with an empty base they print
  nothing and exit 0, which looks like an empty diff. Ask the user for the
  base, or switch to code mode if they meant the current tree.
- All four lists empty — there is nothing to review in diff mode. Say so and
  offer code mode.
- Untracked files are new code: read them in full.

Report only what the change **introduces or makes reachable**: a new sink, a
removed check, a widened permission, a new route to old vulnerable code. An old
vulnerability the diff does not touch goes under "Outside the diff" at the end
of the report, one line each, and never counts toward the score.

## Parts mode and merging two reports

**Parts mode** — code mode for a large repository, when the user chose it in
Step 0. Cutting the code into pieces loses exactly what crosses them: a
module that calls another's service trusting it to check, data one module
writes and another renders. So the parts share a map, and the seams get a
pass of their own.

1. **Map, once, for the whole repository, without reading logic.** Write it
   to `<scratch>/map.md`: the modules (build modules, else top-level
   packages or directories) with their entry points; the **trust nodes**
   every module depends on — the authentication filter, where the caller's
   identity comes from, base controllers, shared permission checks, the
   shared data-access layer (the language guide says where to look); and
   which module calls which. Read the trust nodes in full: they belong to
   every part. **Run the language guide's grep patterns here, over the whole
   repository**, and put the hits in the map by module: sinks are not a
   part of their own. A run on 3607 Java files gave the sink sweep to a fifth
   part; it was stopped after SQL, and the review missed the remote code
   execution a single pass had found through one of those patterns.
2. **One part per module**, a subagent each where the assistant has them
   (in Claude Code with `model` set to the session's model, as in Step 5),
   one after another where it does not. Each part gets the map and its own
   files, runs Steps 2 and 4 on them, and returns candidates plus the list
   of files it read. Candidates, not findings: refutation stays in Step 5.
3. **Seams.** One pass over the borders from the map: calls into another
   module's services that skip its controller's checks, data written in one
   module and read or rendered in another (stored XSS, second-order SQL),
   message consumers that trust what another module produced.
4. **Then Steps 3, 5, 6 and 7 as usual**: scanners once for the whole
   repository, candidates refuted one by one, variants searched across
   the whole repository — a hole found in one part is looked for in all of
   them — and one report.

Rules learned on that run (five parts, about 45 candidates):

- **A refutation budget.** Merge duplicate candidates, order them by what an
  attacker gains and how little the attacker needs, and refute the strongest
  12. The rest go into the report under "Unverified candidates", one line
  each. Refuting all 45 is about nine waves of refuters; the 12 took eleven
  minutes.
- **Never stop to ask in a run nobody answers.** The run above ended its
  turn with three options and no report. Apply the budget and write the
  report; say in its first line what was decided without the user.
- **A part can be stopped early** — the model provider's safety system cut
  three of five parts short there. Do not re-run it in the same session.
  Name what it did not reach under "Not covered", and offer the user a
  separate run of that module.

**Merging two reports** — when the user asks to combine two finished
reviews of the same code, typically the one-pass and the parts review
advised in Step 0. This is not a review: read the two report files, run no
scanner, refute nothing new.

1. One finding per location and class. Where both reports have it, keep the
   higher refutation score and the clearer scenario.
2. Each finding gets a **Found by** line: which review, or both.
3. A candidate unverified in one report and confirmed in the other is a
   finding; unverified in both, it stays unverified.
4. Coverage is the union; "Not covered" lists only what neither reached. The
   summary names both source reports and what each cost.
5. Write the merged report under a new name; never overwrite either source.
