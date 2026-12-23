<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Part of SKILL.md (derived from getsentry/skills, skills/security-review,
     Apache-2.0, with changes), moved here verbatim so SKILL.md stays within the
     read limits of Codex and Opencode. SKILL.md says when to read this file. -->
# security-sieve: posture score and report format

Read at Step 7, before writing the report.

## Posture score

After the findings, compute a score `1-10` for the reviewed code or diff by
this formula — do not adjust it by feel. The same findings always give the
same score.

1. Any **Critical** finding: the score is `1` when there are two or more of
   them or one is a live production secret (in code or in git history),
   otherwise `2`. Stop here.
2. Otherwise: `10 − 4 × High − 1.5 × Medium − 0.5 × Low`, rounded down, and
   never below `3`.

| Findings | Score |
|----------|-------|
| none | 10 |
| 1 Low | 9 |
| 1 Medium, or 4 Low | 8 |
| 2 Medium, or 1 Medium + 2 Low | 7 |
| 1 High | 6 |
| 3 Medium | 5 |
| 1 High + 1 Medium | 4 |
| 2 High or more | 3 |

- Count a finding once, with its variants.
- Needs-verification items and findings outside the diff do not count.

The score is for triage at a glance. It is not CVSS.

---

## Output format

```markdown
## Security review: [file, component or branch]

> **This is an assessment by [model], not a final verdict.** Every finding must
> be checked by a person against the code and the deployment before anything
> is fixed, rotated, published or sent on. What this report does not mention
> was not proven safe.

### Summary
- **Scope**: [files / diff base..HEAD / repository]
- **Coverage**: [parts mode or a narrowed scope: modules reviewed, modules left out and why — omit for a full small review]
- **Model**: [the exact session model id; whether it is one of the tested models named in Step 0 (if not, that the method was not tested on this model, and that it is weaker only when it is older than Opus 5.5 or from a lower tier); the refuters' id confirmed from their transcripts; and, if the session used more than one id, that it switched and which id the findings ran on — never "not certain" when a transcript can settle it]
- **Findings**: X (Y Critical, Z High, ...)
- **Posture score**: N/10
- **Needs verification**: K
- **Tools run**: [semgrep, gitleaks git+dir, trufflehog git+filesystem, ... / none installed; name any tool skipped and why]
- **Secrets in git history**: [scanned by trufflehog / gitleaks — or "NOT scanned: neither trufflehog nor gitleaks is installed"]
- **Secrets in uncommitted files**: [scanned — or "NOT scanned"]

### Findings

#### [VULN-001] [Vulnerability class] (Severity)
- **Location**: `file.py:123`
- **Class**: CWE-89, OWASP A05:2025 Injection
- **Refutation score**: 9/10
- **Found by**: [which review, or both — only in a merged report]
- **Issue**: [what is wrong]
- **Exploit scenario**: [who, which input, what happens]
- **Evidence**:
  ```python
  [vulnerable code]
  ```
- **Fix**: [the change, with code]
- **Variants**: `other.py:45`, `third.py:78` (or "none found")

### Needs verification

#### [VERIFY-001] [Potential issue]
- **Location**: `file.py:456`
- **Refutation score**: 6/10
- **Question**: [what would settle it, and how to check]

### Outside the diff
- `old.py:12` — [one line] (diff mode only)

### Dropped on exclusions
- `file.js:40` — [class, one line] — [the exclusion: "Classes excluded outright" N, or the precedent] (dropped without a refuter, Step 5)

### Unverified candidates
- `file.java:88` — [class, one line: what an attacker would gain] (parts mode, past the refutation budget)

### Not covered
- [modules, sink classes or parts that were not reviewed, or were stopped
  early, and why] (parts mode or a narrowed scope)

### Not assessable from the repository
- [what depends on configuration kept elsewhere — a security group created
  outside, an IAM policy in another repository, a cloud setting — and the
  question that would settle it]
```

No findings: write "No exploitable vulnerabilities found." and list what was
reviewed and which tools ran, so the reader knows what the empty result covers.

List under "Not assessable" what the verdict depends on but the repository does
not contain. It is not a finding and does not count toward the score; it tells
the reader where the review stopped.

### Formats and language

The template above is Markdown. For the other formats keep the same sections,
in the same order, with the same fields:

- **`txt`** — plain text, no Markdown markup: headings in capitals with a line
  of `=` under them, fields as `Location: …`, code indented by four spaces,
  lines up to 80 characters.
- **`html`** — one self-contained file: inline `<style>`, no JavaScript, no
  external fonts, images or scripts, so it opens offline and can be mailed.
  Escape every quoted piece of code (`&lt;`, `&gt;`, `&amp;`); a finding that
  quotes an XSS payload must not execute in the report. Severity may be
  coloured; the text must still say it.

**Language.** Headings, field names and prose follow the chosen language.
Never translate what the reader must match exactly: paths, `file:line`, code,
commands, CWE and OWASP identifiers, commit hashes, tool names and their
messages. The labels VULN-001, VERIFY-001 stay as they are.

**No secret values in any format.** A report names where a credential is —
file, line, commit, detector — never its value, not even part of it.

**The assessment notice opens every report, in every format and language**,
right under the title: a report travels without the README that explains it.
In `txt` it is a paragraph under the title; in `html` a box above the
summary. Translate it into the report's language; never drop or shorten it.

## Choosing the report's file name

- **Never overwrite a report.** Several reviews can run at once — parallel
  subagents, a second run on the same repository the same day. Before writing,
  check whether the file exists, and if it does, choose a name that tells the
  reports apart: the scope (`-diff`, `-api`, `-terraform`), the time
  (`-1645`), or a number (`-2`). Pick what a reader of the directory would
  understand; say the final path in the chat. Decide the name with this
  command, in the same call that writes the file — a rule in prose was
  skipped, and a 36 KB report was replaced by a 7 KB one:

  ```bash
  f="$HOME/security-reviews/<repo>-$(date +%F).md"     # the path chosen in Step 0
  b="${f%.*}"; e="${f##*.}"; n=2
  while [ -e "$f" ]; do f="$b-$n.$e"; n=$((n+1)); done
  echo "$f"                                             # write here, then chmod 600
  ```

  A name the scope already tells apart (`-diff`) still goes through the loop.
