# Contributing

Thanks for your interest. This repository is maintained mostly by automated agents under strict, deterministic
gates, so contributions follow a fixed shape:

- **Issues** are welcome. Never paste real email content, addresses, headers or credentials; redact them.
- **Pull requests** need a [Conventional Commits](https://www.conventionalcommits.org/) title of at most 50
  characters with a short lowercase imperative subject (for example `fix(lmtp): retry on 421`), because the
  squash commit uses the PR title and nothing else. Commit bodies, where needed, wrap at 72 characters.
- Commits should be **signed**. Every commit on `main` is signed and shows as *Verified* on GitHub.
- Workflows from first-time and outside contributors run only after a maintainer approves them.
- Changes to files listed in [CODEOWNERS](CODEOWNERS) (CI, governance, delivery and acknowledgement ordering)
  always need the maintainer's review.
- New runtime dependencies need maintainer approval; licences must be MIT, BSD, Apache-2.0, ISC or MPL-2.0.

The operating rules for agents, which also apply to people, are in [AGENTS.md](AGENTS.md).
By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
