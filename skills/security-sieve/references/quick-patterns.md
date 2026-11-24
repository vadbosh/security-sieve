<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Part of SKILL.md (derived from getsentry/skills, skills/security-review,
     Apache-2.0, with changes), moved here verbatim so SKILL.md stays within the
     read limits of Codex and Opencode. SKILL.md says when to read this file. -->
# security-sieve: quick patterns

Read at Step 4. Every line is a **candidate** to trace, not a verdict.

### Usually critical when the input is attacker-controlled
```
eval(user_input)           # any language
exec(user_input)           # any language
pickle.loads(user_data)    # Python
yaml.load(user_data)       # Python (not safe_load)
unserialize($user_data)    # PHP
deserialize(user_data)     # Java ObjectInputStream
shell=True + user_input    # Python subprocess
child_process.exec(user)   # Node.js
```

### Usually high when the input is attacker-controlled
```
innerHTML = userInput              # DOM XSS
dangerouslySetInnerHTML={user}     # React XSS
v-html="userInput"                 # Vue XSS
f"SELECT * FROM x WHERE {user}"    # SQL injection
`SELECT * FROM x WHERE ${user}`    # SQL injection
os.system(f"cmd {user_input}")     # command injection
```
