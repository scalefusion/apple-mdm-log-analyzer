# Security policy

`mdm-log-analyzer` reads logs collected from managed Apple devices. Those logs
can carry device identifiers, user names and other sensitive data, so we take
reports about this tool seriously and thank everyone who sends one.

## Supported versions

Security fixes are released for the latest minor version only.

| Version | Supported |
|---------|-----------|
| 1.1.x   | Yes       |
| < 1.1   | No — please upgrade |

## Reporting a vulnerability

**Please do not report security issues through public GitHub issues,
discussions or pull requests.** A public report discloses the problem before
users can protect themselves.

Report privately through GitHub: open the repository's **Security and
quality** tab, go to **Advisories**, and click **Report a vulnerability**, or
go straight to
<https://github.com/scalefusion/apple-mdm-log-analyzer/security/advisories/new>.
Only the maintainers can see the report. A GitHub account is needed to use the
form.

### What to include

- The version or commit you tested
- What an attacker can achieve, and what they need to have or do first
- Steps to reproduce, ideally a minimal proof of concept
- How you would fix it, if you have an idea

Please test only against your own installation and your own data. Do not
include real customer or device data in a report. Use synthetic logs or
redacted samples instead.

## What happens next

1. We confirm we have received your report.
2. We reproduce and assess the issue, and tell you whether we accept it.
3. We fix it privately, in a GitHub security advisory. You can be added to
   the advisory to review the fix before it ships.
4. We publish a release with the fix, then publish the advisory. Where it
   applies, we request a CVE ID.
5. We credit you in the advisory, the release notes and `CHANGELOG.md`,
   using the name or handle you choose. Tell us if you would rather stay
   anonymous.

We ask that you keep the issue confidential until the fixed release is
published. We will agree a disclosure date with you if the fix takes longer
than expected.

## Scope

**In scope:** code in this repository, including:

- Bypasses of the redaction layer (sensitive data reaching tool output or reports)
- Reading or writing files outside the bundle or archive being analysed
- Path traversal or unsafe handling of tarballs, zips, bundle folders and `.logarchive` input
- Inputs that exhaust memory, disk or CPU, or that hang the MCP server
- Vulnerabilities in `tools/collect-mdm-logs.sh` and the other scripts in `tools/`

**Out of scope:**

- Vulnerabilities in third-party dependencies (for example the `mcp` SDK) or
  in Apple's `log` tool. Please report these to the upstream project. Tell us
  as well if this tool makes the problem worse.
- Findings that need the analyst to deliberately point the tool at their own
  sensitive files
- The Scalefusion product and scalefusion.com, which are covered by
  Scalefusion's own vulnerability disclosure process

This repository is not part of a paid bug bounty program.
