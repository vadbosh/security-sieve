# security-sieve

> [!CAUTION]
> ### ⚠️ THE MODEL DECIDES WHAT THIS REVIEW FINDS
>
> 🔴 **The same skill on the same code finds different vulnerabilities on
> different models.** One multi-tenant API with 7 confirmed vulnerabilities,
> reviewed whole:
>
> | Model | Found |
> |---|---|
> | Claude Opus | 5 of 7, and 1 more as a suspicion |
> | GPT-6 | 5 of 7 — not the same 5 |
> | GPT-5, GPT-5.6 | 2–3 of 7; every bug where one customer reads or changes another's data was missed |
>
> The newer models reviewed the same API on 2026-12-23, 70 commits later. Two
> of the seven vulnerabilities had been fixed in the code by then, five
> remained. One run per model, reasoning effort `high`:
>
> | Model | Found of the 5 | Findings in the report | Time and cost |
> |---|---|---|---|
> | Claude Opus 5.6 | 5 | 32, and 20 more to verify | 50 minutes, USD 77 |
> | GPT-6.2 Sol in Codex | 4; missed a private key in git history | 9, and 3 more to verify | 16 minutes, cost not measured |
>
> No person has checked the findings outside the five.
>
> 🔴 **Run it on the strongest model you have, and at its highest reasoning
> level.** For anything that matters, run it on two different strong models
> and merge the reports. An empty report from a weaker model does not mean
> the code is safe. The skill names its model when it starts, and the report
> names it too.
>
> 🔴 **The report is an ASSESSMENT, not a final verdict.** It is a model's
> estimate of what is exploitable. A person must check every finding against
> the code and the deployment before anything is fixed, rotated, published or
> sent to a client. What the report does not mention is not checked.

> [!WARNING]
> ### 🟠 THE MODEL CAN CHANGE HALFWAY THROUGH A REVIEW
>
> This was seen on Opus 5.5; one full review on Opus 5.6 ran without it.
> Opus 5.5's safeguards may flag a review as cybersecurity work. The model
> provider (Anthropic) then switches the session to Opus 4.8, a weaker model,
> on the fly, while the chat still says "Opus". This is the provider's
> decision: neither the skill nor you can prevent it, only notice it and
> switch back. From then on, the checks of the findings run on the
> weaker model too. The skill reads the session log and says so in the first
> line of the review and in the report. When it does, switch back with
> `/model` and run the review again. Codex works the same way. OpenAI can
> route a request to a weaker model ("Trusted Access for Cyber"), and the
> skill checks the Codex session log for it. Opencode was not checked; there
> the skill names the model the host reports.

> [!NOTE]
> 🔵 **A large repository costs time and money, and a single pass does not read
> all of it.** On Claude Opus, 144 C# files took 8 minutes; 3888 Java files
> took 27 minutes and USD 42. Opus 5.6 is slower and costs more, because it
> checks more suspicions: 147 C# files took 50 minutes and USD 77. In the run
> on 3888 files, the search looked at about one file in nine, chosen by the
> model. Above 50 source files the skill says what a review cost before it
> starts. Above 500 it also offers to narrow the scope: selected modules, the
> branch's changes, or the repository in parts. In parts, every module gets
> its own pass. A shared map and a pass over the module borders keep the
> connections between modules in view. A module reviewed on its own would miss
> them. On the same 3888 files the parts run took 33 minutes and USD 57. It
> confirmed 16 vulnerabilities and listed what it did not reach; the single
> pass confirmed 17. Each found what the other missed: the single pass a
> remote code execution, the parts run seven holes in business logic. For
> important code, run both as two separate reviews and ask to merge the two
> reports. One run doing both cost USD 80 and confirmed only 6: two searches
> found more than one session could check.

A security-review skill for Claude Code, Codex and Opencode that **reports only
vulnerabilities an attacker can exploit**.

It works in two passes. First it collects candidates. Then it checks each
candidate again, on its own, trying to prove it is not a vulnerability. Only
vulnerabilities scored at least 8 of 10 go into the report.

Installation tested on Linux, macOS and Windows — in the `bash:3.2` image and
with PowerShell 7; real macOS and Windows PowerShell 5.1 are untested.

The refutation step alone was also compared. Sonnet re-checked the same four
suspicions as Opus and confirmed the same vulnerabilities. It missed that a
stolen token keeps working after a password change, and it kept one false
suspicion that Opus dropped.

[Русская версия](README.RU.md) · [How it works](docs/guide.en.md)

## Install

Linux, macOS:

```bash
git clone https://github.com/vadbosh/security-sieve.git
cd security-sieve
./install.sh
```

Windows:

```powershell
.\install.ps1
```

The installer copies the skill into the skills directory of every assistant it
finds: `~/.claude`, `~/.config/opencode`, `~/.codex`. `--dry-run` / `-DryRun`
shows what it would write.

Run it in the assistant:

```
/security-sieve                  # the current branch against its merge base
/security-sieve src/api/         # a directory
/security-sieve threat model of the upload service
```

Before it starts, the skill asks three questions, and a fourth for a large
repository:

- where to write the report — by default `~/security-reviews/`, outside the
  repository;
- the format — Markdown, plain text or a single HTML file;
- the language — the language of the session or English;
- above 500 source files, the scope — in parts, selected modules, the whole
  repository in one pass, or only the branch's changes. Before this question
  the skill says what a review of that size cost when it was measured, and
  lists the modules to choose from.

## Dependencies

Only the assistant is required. Everything else comes from additional tools —
see the dependency table. The skill runs what is installed, installs nothing,
and the report says what ran.

> [!IMPORTANT]
> 🟣 **Install `trufflehog`, `gitleaks` and `jq`.** Only `trufflehog` and `gitleaks`
> let the review see git history: a key deleted three commits ago is still in
> every clone. Without them the report says "Secrets in git history: NOT scanned".
> `jq` keeps secret values out of the model's view; without it `trufflehog`,
> `semgrep` and `trivy` are skipped.
>
> ```bash
> brew install trufflehog gitleaks jq
> ```
>
> Other systems: [trufflehog](https://github.com/trufflesecurity/trufflehog/releases),
> [gitleaks](https://github.com/gitleaks/gitleaks/releases),
> [jq](https://jqlang.org/download/).

> [!NOTE]
> 🔵 **Windows.** The scanners exist for Windows:
> - [trufflehog](https://github.com/trufflesecurity/trufflehog/releases): `windows_amd64` and `windows_arm64` archives on its releases page;
> - [gitleaks](https://github.com/gitleaks/gitleaks/releases): `winget install --id Gitleaks.Gitleaks`;
> - [checkov](https://github.com/bridgecrewio/checkov): `pip install checkov`;
> - [semgrep](https://semgrep.dev/resources/whats-new/): runs natively, `pip install semgrep`.
>
> The skill runs them through `scripts/scan.sh`, which needs bash. With Git
> for Windows installed and the tools on `PATH`, Claude Code runs it in Git
> Bash and the review is complete. Without Git Bash the review is basic: the
> model reads the code, and no scanner runs.

| Tool | Required | Adds | Without it |
|---|---|---|---|
| Claude Code, Codex or Opencode | yes | runs the skill | — |
| `git` | for diff mode | the merge base, the branch diff, untracked files | No diff mode; files and directories are still reviewed |
| `bash` | for scanners | runs the scanner commands. On Windows: Git Bash | **Basic review**: the model reads the code, no scanner runs. The installer and the report say so |
| [`jq`](https://jqlang.org/download/) | strongly recommended | reads the output of `trufflehog`, `semgrep` and `trivy` without secret values and quoted source lines | `trufflehog`, `semgrep` and `trivy` are skipped; `gitleaks`, `osv-scanner` and `checkov` still run |
| [`trufflehog`](https://github.com/trufflesecurity/trufflehog) | strongly recommended | secrets in every commit and in files not committed yet | If `gitleaks` is missing too, a secret is found only when it is in a file the model reads |
| [`gitleaks`](https://github.com/gitleaks/gitleaks) | strongly recommended | the same, with other rules; values masked by `--redact` | If `trufflehog` is missing too, a secret is found only when it is in a file the model reads. Either one alone covers git history |
| [`semgrep`](https://semgrep.dev/docs/getting-started/) | optional | code patterns in many languages (SQL built by concatenation, weak crypto, and the like). Each hit is a candidate the review then tries to refute, not a verdict. Downloads its rules from the Semgrep registry | The model follows the code from the entry points; on a large tree it may miss a sink far from them |
| [`osv-scanner`](https://google.github.io/osv-scanner/) | optional | dependency versions with known vulnerabilities (CVEs), from lockfiles. Checks them against a local database it downloads itself (about 200 MB per ecosystem) and re-downloads only when the server's copy changes, so package names and versions never go to `api.osv.dev` | The report lists no vulnerable dependencies. In threat-model mode that is the whole dependency coverage; in code mode a CVE still reaches the report, but only where the review sees the vulnerable call in the code |
| [`trivy`](https://trivy.dev/) | optional | a second opinion on dependency CVEs and IaC misconfiguration, overlapping `osv-scanner` and `checkov` | Dependencies are left to `osv-scanner`, IaC to `checkov`; the review loses nothing it does not already cover |
| [`checkov`](https://www.checkov.io/) | optional | policy checks for Terraform, Kubernetes, Dockerfiles and CI; each violation becomes a candidate for the review | Terraform and Kubernetes are reviewed from the guides alone, by reading |

Secret values never reach the model: the skill masks the output of the secret
scanners and drops the source lines `semgrep` and `trivy` quote. It needs no
redaction tool on your machine.

## What it checks

| Area | What it looks for | Guide in `skills/security-sieve/` (`references/` unless named) |
|---|---|---|
| **Injection** | SQL, NoSQL, OS command, LDAP, template injection | `injection.md` |
| **Browser output** | Reflected, stored and DOM XSS; CSRF | `xss.md`, `csrf.md` |
| **Access** | Authorization, IDOR, privilege escalation; sessions, password storage | `authorization.md`, `authentication.md` |
| **Data** | Weak crypto and randomness, secrets exposure, PII, deserialisation | `cryptography.md`, `data-protection.md`, `deserialization.md` |
| **Files and requests** | Path traversal, uploads, XXE; SSRF | `file-security.md`, `ssrf.md` |
| **API and logic** | Mass assignment, GraphQL, race conditions, workflow bypass | `api-security.md`, `business-logic.md` |
| **Configuration** | Headers, CORS, debug mode, fail-open error handling, logging | `misconfiguration.md`, `error-handling.md`, `logging.md` |
| **Supply chain** | Dependencies, build, unpinned third-party code | `supply-chain.md` |
| **Secrets** | Keys in code and in git history, including deleted ones | scanners + `SKILL.md` |
| **AI agents** | Tools with side effects, MCP servers and clients, skills, hooks, prompt injection | `agentic.md`, `modern-threats.md` |
| **Python** | Django, Flask, FastAPI | `languages/python.md` |
| **JavaScript, TypeScript** | Node, Express, React, Vue, Next.js | `languages/javascript.md` |
| **PHP** | Laravel, Symfony, plain PHP | `languages/php.md` |
| **C#** | ASP.NET Core, ADO.NET, EF Core, Dapper | `languages/csharp.md` |
| **Java, Kotlin** | Spring Boot, Spring Security, JPA/Hibernate, JDBC, MyBatis, Servlets | `languages/java.md` |
| **Containers** | Dockerfile and runtime | `infrastructure/docker.md` |
| **Kubernetes, Helm** | Pod security, RBAC, secrets, ingress, charts | `infrastructure/kubernetes.md` |
| **Terraform** | IAM, ports and services open to the internet, state and secrets in HCL | `infrastructure/terraform.md` |
| **CI/CD** | GitHub Actions, GitLab CI, Jenkins | `infrastructure/ci-cd.md` |
| **Cloud** | IAM policies, secrets managers and Vault, service TLS | `infrastructure/cloud.md` |
| **Threat model** | STRIDE, attack surface, CVE and dependency triage | `threat-modeling.md` |

Each finding has its file and line, CWE, OWASP Top 10:2025 category, exploit
scenario, refutation score, fix and variants — the same pattern elsewhere in the
repository. What the skill deliberately does
not report — denial of service, missing hardening, theoretical races — is in
[the guide](docs/guide.en.md#what-it-does-not-report).

## License

Apache-2.0 for the skill and our guides; the reference material from
[getsentry/skills](https://github.com/getsentry/skills) stays CC BY-SA 4.0.
Details: [docs/guide.en.md](docs/guide.en.md#license-and-provenance), `NOTICE`.
