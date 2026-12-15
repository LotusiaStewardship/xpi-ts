# Security Policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the Security tab of this repository.
2. Choose "Report a vulnerability".
3. Describe the finding and include a proof of concept when you have one.

Do not open a public issue for a vulnerability. Public disclosure before a fix
is a coordinated-disclosure failure.

## What to expect

- Reports are triaged by the maintainer (`@maff1989`), with an acknowledgment
  within 5 business days.
- A fix ships as a patch release through the normal release process
  (`RELEASE.md`). The reporter is credited unless they ask otherwise.

## Scope

Findings in signature handling, MuSig2, sighash, the script interpreter, and
transaction serialization are treated as high severity. Findings in
documentation, examples, or tooling are welcome through ordinary issues.
