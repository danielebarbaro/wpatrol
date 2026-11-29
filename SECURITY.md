# Security policy

wpatrol runs as root on web servers and reads the configuration and the
database of every site: its own security matters.

## Reporting a vulnerability

Please report vulnerabilities **privately**, through
[GitHub's private vulnerability reporting](https://github.com/encodia/wpatrol/security/advisories/new),
and not in a public issue. Include the version (`wpatrol version`), what an
attacker can do and how to reproduce it.

You will get an answer within a few working days. Once a fix is released,
the advisory is published, crediting you unless you prefer otherwise.

## Supported versions

Only the latest release gets fixes. `wpatrol self-update` installs it, and
every server notifies when a newer release exists.

## What is in scope

- The wpatrol binary and the installer (`install.sh`).
- The release pipeline: the signature of releases (minisign) and how
  `self-update` and the installer verify it.

Findings that wpatrol reports, or fails to report, about a WordPress site are
not vulnerabilities of wpatrol: open a normal issue, without names of
servers or sites.

## How releases are protected

- Every release has a `checksums.txt` signed with minisign. The public key
  is built into wpatrol and into the installer, and `self-update` refuses a
  binary whose checksum or signature does not match.
- Every published file also has a build provenance attestation (Sigstore,
  stored on GitHub): `gh attestation verify <file> --repo encodia/wpatrol`
  proves it was built by the release workflow of this repository from the
  tagged commit; the same attestation is a file of the release
  (`wpatrol.intoto.jsonl`). Every binary comes with a CycloneDX SBOM.
- The signing key is available only to the release job, which runs on
  tags of `main` and needs the approval of a maintainer.
- Workflow actions are pinned to a commit; dependencies are checked with
  `govulncheck` and updated by Dependabot; OpenSSF Scorecard checks the
  practices of the repository every week; the readers of untrusted input
  are fuzzed every week.
