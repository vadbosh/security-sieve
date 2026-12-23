<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Part of SKILL.md (derived from getsentry/skills, skills/security-review,
     Apache-2.0, with changes), moved here verbatim so SKILL.md stays within the
     read limits of Codex and Opencode. SKILL.md says when to read this file. -->
# security-sieve: checking which model ran the review

Read at Step 0, after naming the model, and again before writing the report's
Model field.

Check the session transcript (`~/.claude/projects/<cwd-slug>/<session-id>.jsonl`)
for it: `rg -o '"model":"claude-[^"]*"' "<file>" | sort -u` lists the distinct
ids, and `rg -c '"subtype":"model_refusal_fallback"' "<file>"` shows whether
a fallback fired. Match the field, not the bare word: a session that talks
about the fallback mentions it in its own messages, and a bare-word count read
24 where one event had fired. More than one id means part of the work ran on
each; the report's Model
field says so and names which id the findings and the refuters actually ran
on. The operator can edit the flagged turn and retry on the model the
review started on, or accept the weaker one — either way the report records the fallback. Cannot read the
transcript — say which id the system prompt reports now and that an earlier
part may have run on another; never write "not certain" when a transcript
could have settled it.

**Codex switches models too, and records it.** OpenAI's "Trusted Access for
Cyber" can route a request to another, weaker model mid-session (the Codex
interface says so on that turn). Codex writes the model of every turn into
its session log, `~/.codex/sessions/<YYYY>/<MM>/<DD>/rollout-*.jsonl`, as
the `model` field of each `turn_context` record:
`rg -o '"model":"[^"]*"' "<file>" | sort | uniq -c`. More than one id means
part of the review ran on each — report it the same way. Opencode: not
checked; name the model the host reports and say a mid-run change was not
confirmed.
