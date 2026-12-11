# NixSec

**A read-only Linux security baseline audit for a single host.**

Run one Bash script to see who can administer a server, how SSH is configured, which services are listening, and what needs attention first. NixSec prints a terminal summary and writes standalone HTML, Markdown, and JSON reports.

Built by **clevergod**.

## Contents

- [Who it is for](#who-it-is-for)
- [Quick start](#quick-start)
- [What it checks](#what-it-checks)
- [Reports and coverage](#reports-and-coverage)
- [Usage examples](#usage-examples)
- [Optional CVE checks](#optional-cve-checks)
- [License](#license)

## Who it is for

| Audience | When to use NixSec |
| --- | --- |
| System administrators and DevOps | Review a new VPS, check a host after configuration changes, or build a remediation list. |
| Developers who run Linux services | Check how SSH, listening services, and privileged access are configured on a deployment host. |
| Security engineers | Collect local evidence for a baseline review and hand off findings with remediation guidance. |

NixSec runs on Linux VPSes, virtual machines, containers, and dedicated hosts. Debian and Ubuntu have the most complete package checks. Individual checks depend on the tools, privileges, and data available on the host.

## Quick start

Run on the Linux host you want to audit:

```bash
curl -fsSL https://raw.githubusercontent.com/cleverg0d/NixSec/main/NixSec.sh | sudo bash
```

This runs the current script from `main` as root. Reports go to the default directory, usually `/root/.local/share/nixsec` when run with `sudo`. The terminal prints the actual paths.

To inspect the script before running it or choose a report directory:

```bash
curl -fsSL https://raw.githubusercontent.com/cleverg0d/NixSec/main/NixSec.sh -o NixSec.sh
sudo bash NixSec.sh --out ./nixsec-report
```

Requires **Bash 4.4+**. Install `iproute2` for socket inventory. Root access enables protected checks such as reading local password metadata and inspecting effective sudo permissions. Without root, the terminal and report show a limited-coverage warning and record skipped checks.

Open the generated `.html` file in a browser. The report is self-contained and works offline.

## What it checks

| Area | Checks and inventory |
| --- | --- |
| Accounts and sudo | Empty local password fields, UID 0 accounts, privileged groups, effective sudo grants, broad passwordless rules, and account-file permissions |
| SSH | Root login, password and keyboard-interactive settings, local key sources, and per-user policy for a sampled connection context |
| Network and firewall | TCP and UDP listeners, bind addresses, owning processes where visible, and local firewall state |
| Privileged files and persistence | SUID, SGID, file capabilities, and permissions on sensitive startup files |
| Containers | Docker socket access and privileged container settings |
| Updates and operations | Cached package updates, APT security candidates and index age, restart indicators, logging, and local certificate files |

Use the findings and skipped checks together to decide what to fix and what to verify manually. A wildcard listener shows how a service binds locally. External reachability depends on firewall, routing, and provider rules. SSH policy snapshots apply to the connection context being evaluated.

## Reports and coverage

| Output | What you get |
| --- | --- |
| Terminal | Startup banner, coverage, score, and the highest-priority findings |
| HTML | Server summary, severity chart, and expandable findings with evidence and remediation |
| Markdown | A readable report for review or handoff |
| JSON | Structured findings, diagnostics, and coverage for automation |

**Passed checks** shows the number passed out of checks with a verdict plus skipped checks. Informational notes and diagnostics are counted separately. Use `--redact` when preparing a report to share, then review the result for sensitive operational details.

### HTML report

![NixSec HTML report showing the server summary, severity chart, and an expanded finding](docs/screenshots/report.png)

### Terminal

![NixSec terminal output showing the ASCII banner, audit summary, and priority findings](docs/screenshots/terminal.png)

Both screenshots use a demonstration host and sample findings.

## Usage examples

```bash
# Run a smaller set of checks
sudo bash NixSec.sh --quick

# Focus on access and listeners
sudo bash NixSec.sh --section ssh,users,ports --out ./nixsec-report

# Evaluate SSH policy for a particular source, destination, and port
sudo bash NixSec.sh --ssh-from 192.0.2.10 --ssh-local 192.0.2.20 --ssh-port 22

# Audit over SSH and save reports locally
bash NixSec.sh --remote audit@example.org --redact --out ./nixsec-report
```

Run `bash NixSec.sh --help` for all options. Exit codes: `0` no HIGH or CRITICAL finding, `1` HIGH, `2` CRITICAL, `3` usage or setup error. Check coverage alongside the exit code when using the script in automation.

## Optional CVE checks

Supply trusted vendor data locally on the audited host:

```bash
sudo bash NixSec.sh --cve-data ./debian-security-tracker.json
```

Use Debian Security Tracker JSON on Debian or uncompressed Ubuntu OVAL XML for the matching Ubuntu release. This mode requires Python 3 and, for Ubuntu, OpenSCAP. Results depend on the supplied advisory data and the installed package inventory.

## License

[MIT](LICENSE).
