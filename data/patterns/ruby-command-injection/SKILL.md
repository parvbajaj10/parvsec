---
name: ruby-command-injection
description: >-
  OS command injection in Ruby where user input reaches a shell - backticks,
  %x[], system/exec/spawn with a single interpolated string, IO.popen("|..."),
  or Open3 with sh -c. The multi-arg array forms with a fixed binary are the safe
  counter-example.
version: "1.0.0"
status: "active"
reviewer_lane: "ruby-reviewer"
cwe: ["CWE-78"]
applicable_languages: ["ruby"]
applicable_frameworks: ["rails", "sinatra"]
applicable_repos: ["all"]
provenance: "generic"
---

# OS command injection in Ruby

## What This Checks

User input reaching a shell interpreter:

- Backticks `` `#{x}` `` and `%x[#{x}]`
- `system("... #{x}")`, `exec("... #{x}")`, `spawn("... #{x}")` - the
  **single-string** form runs through the shell
- `IO.popen("... #{x}")`, `Kernel.open("|#{x}")` (the leading `|` makes `open`
  execute a command)
- `Open3.capture2/capture3/popen3("sh", "-c", "... #{x}")` or the string form

## Detection Pattern

```bash
grep -rnE '`[^`]*#\{|%x[\[({][^]})]*#\{' --include='*.rb' app lib
grep -rnE '\b(system|exec|spawn)\(\s*["'"'"'][^,]*#\{' --include='*.rb' app lib
grep -rnE 'IO\.popen\(|Kernel\.open\(\s*["'"'"']\||\bopen\(\s*["'"'"']\|' --include='*.rb' app lib
grep -rnE 'Open3\.(capture2|capture3|popen3|capture2e)\(' --include='*.rb' app lib
```

## Heuristics
- The **array/multi-arg** form with a fixed binary is SAFE: `system("git",
  "clone", url)`, `Open3.capture2("convert", path)` - the shell is never invoked,
  and args cannot break out (the binary itself is constant).
- `Kernel#open`/`URI.open` on a value starting with `|` is command execution,
  not file I/O - a classic Ruby footgun (also an SSRF surface).
- Even a "validated" filename spliced into a string command is injectable via
  shell metacharacters unless `Shellwords.escape`d AND the command is fixed.

## False Positive Guidance
- Constant command strings with no interpolation.
- Array-form invocation of a fixed binary.
- Input passed as a non-first array element to a fixed binary (an argument, not
  the program) with no shell.

## Remediation Template
Use the array form: `system(binary, *args)` / `Open3.capture2(binary, *args)`
with a hardcoded binary and user data only as separate arguments. If a shell is
unavoidable, `Shellwords.escape` every interpolated value and pin the command.
Never `open`/`URI.open` a value that may begin with `|`.

## References
- CWE-78: OS Command Injection
- Brakeman `Command Injection`; Ruby `Open3` / `Shellwords` docs
