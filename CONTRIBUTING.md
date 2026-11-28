# Contributing

Thank you for your interest in wpatrol!

## Issues: yes

Issues are welcome: bugs, false positives and false negatives, ideas for
checks, documentation that is unclear. Use the templates, and **remove
server names, site names, paths, IP addresses and e-mail addresses** from
what you paste: issues are public.

Vulnerabilities of wpatrol itself are reported privately: see
[SECURITY.md](SECURITY.md).

## Pull requests: not yet

For now the project does not accept pull requests: they are closed
automatically, with a note. If you have a change in mind, open an issue and
describe it; this may change once the project settles.

## Principles

Proposals are weighed against what wpatrol promises:

- it never runs the code of the sites (no WordPress, no WP-CLI, no PHP):
  configuration and files are read as text;
- it only reads the database, in a read-only session;
- it reports what it could not check instead of skipping it silently;
- precise signatures over generic ones: a false positive at every scan costs
  more than it helps;
- one static binary, no dependencies on the server.

## Development

See the "Development" section of the [README](README.md).
