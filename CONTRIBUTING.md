# Contributing to veasna-core

Thank you for helping. This project is meant to be built by many people, so this page tries to
answer every question before you need to ask it.

## Ways to help

- **Code:** pick a 🟢 task in [ROADMAP.md](ROADMAP.md) or an issue labelled `good first issue`.
- **Review:** read open pull requests against [PROTOCOL.md](PROTOCOL.md). A second pair of eyes
  on crypto is always welcome.
- **Spec:** find something unclear or wrong in PROTOCOL.md and open an issue.
- **Test:** run `veasna-cli` on unusual networks (hotel Wi-Fi, mobile data, IPv6-only) and report
  what happens.
- **Translate** (once the apps have text).

## Before you start

1. Read [AGENTS.md](AGENTS.md) §1. Its six rules apply to people as well.
2. For anything bigger than a small fix, open an issue first and say what you plan to do. That
   saves everyone wasted work.
3. Comment on the issue so that two people don't do the same task.

## Clean-room and licensing

- Everything here is MIT licensed. By opening a pull request, you agree that your contribution is
  licensed under MIT. That means anyone, **including the project's maintainers in their own
  closed-source products**, may use, change and ship your contribution, as long as the MIT
  notice is kept.
- Write the code yourself, from PROTOCOL.md and public documentation. **Do not copy code from
  other messengers**, including closed-source apps that speak this protocol, and including code
  you had access to at work. If you once worked on such a code base, say so in your first pull
  request, so a maintainer can ask for a second reviewer.
- Sign off each commit (`git commit -s`). This adds a
  [Developer Certificate of Origin](https://developercertificate.org/) line, which states that you
  have the right to submit the work.

## Development setup

```bash
rustup toolchain install stable      # 1.91+
cargo install cargo-deny
python3 -m pip install cryptography  # only to regenerate test vectors
cargo test
```

## Making a change

1. Branch from `main`: `feat/<topic>`, `fix/<topic>` or `docs/<topic>`.
2. Write the test first. For anything that crosses the wire, that means a vector.
3. Keep each pull request to one topic.
4. Run the checks in [AGENTS.md](AGENTS.md) §3.
5. Add a plain-language line under **Unreleased** in `CHANGELOG.md`.
6. Open the pull request and fill in the template.

## Changing the protocol

Protocol changes follow [PROTOCOL.md §13](PROTOCOL.md#13-changing-this-protocol). In short:

1. Open an issue labelled `protocol` first.
2. Change the spec, the vectors and the code in one pull request.
3. Make additions optional (the one-field rule).
4. A breaking change needs a new version and a 12-month overlap.

These pull requests need two approving reviews.

## Using AI tools

AI tools are welcome. Say in the pull request which parts an AI wrote or helped with. You are
responsible for every line: read it, run it, and be ready to explain it. Pull requests that look
generated and unchecked will be closed.

## Review

- A maintainer answers within a week. Ping the pull request if nobody has.
- A review comment is about the code, never about you.
- Crypto, protocol and storage-migration changes need two approvals. Everything else needs one.

## Code of conduct

Be kind and patient, and assume good faith. Harassment of any kind is not tolerated. Report
problems privately to the maintainers (see [SECURITY.md](SECURITY.md) for how to reach them).
