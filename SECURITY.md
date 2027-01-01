# Security policy

ExposureIQ is a defensive attack surface management tool. Use it only on
domains and systems you own or have explicit written permission to test. This
policy covers vulnerabilities in ExposureIQ itself, not findings that
ExposureIQ reports about your own assets.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability
reporting:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability**
   (direct link: <https://github.com/ExposureIQ-Project/ExposureIQ/security/advisories/new>).
3. Describe the problem, the affected version or commit, and how to reproduce
   it with synthetic data.

A private report is visible only to you and the maintainers, who can follow
up with you in the same advisory.

## Do not report in public

Do not open a public issue, pull request or discussion for a vulnerability.
Public issues must never contain:

- exploit steps, proof-of-concept code or payloads;
- secrets of any kind, such as API keys, tokens, passwords or the viewer's
  per-launch URL token;
- private scan results, real host names, IP addresses or reports from systems
  you were authorized to test.

If you are unsure whether something is a security problem, report it privately
first. Ordinary bugs and feature ideas belong in
[issues](https://github.com/ExposureIQ-Project/ExposureIQ/issues).

## Scope

In scope:

- the `exposureiq` package, CLI, TUI, local web viewer and generated reports;
- the Windows helper scripts (`run.bat`, `run.ps1`, `scripts/`);
- anything that lets ExposureIQ probe targets outside `scope.txt`, leak an AI
  provider key, read files outside the results folder, or accept connections
  from other machines.

Out of scope:

- vulnerabilities in third-party tools such as Nmap, Subfinder or an AI
  provider; report those to their maintainers;
- findings about websites or hosts that were scanned with ExposureIQ;
- requests to add offensive features. ExposureIQ is for authorized,
  defensive use only and does not exploit services.
