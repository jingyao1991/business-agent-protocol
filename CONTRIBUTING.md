# Contributing to the Business Agent Protocol

Thanks for helping shape BAP. It is a **draft (0.1)** with **no production
adopters yet** — which means implementer feedback right now has outsized
influence on what the protocol becomes. The most valuable contributions are
attempts to implement it and reports of where it breaks.

## Ways to contribute

- **Implement it.** Build a business endpoint or an agent client against
  [spec/CORE.md](spec/CORE.md), [schemas/](schemas/), and the reference
  implementation in [reference/typescript/](reference/typescript/). Every
  ambiguity you hit is a spec bug — file it.
- **Break it.** Adversarial review of the consent model, approval binding,
  receipt/dispute evidence, and threat model ([SECURITY.md](SECURITY.md))
  is explicitly wanted. For exploitable vulnerabilities, follow the
  disclosure process in SECURITY.md instead of opening a public issue.
- **Propose changes.** Substantive protocol changes go through the proposal
  process in [GOVERNANCE.md](GOVERNANCE.md). Small fixes (typos, clarifying
  wording that doesn't change semantics, example corrections) can go
  straight to a pull request.
- **Become a design partner.** If you build appointment/reservation or
  local-services software, or a personal agent, open an issue titled
  `Design partner: <your thing>` describing your use case and where the
  quote → approve → execute → receipt lifecycle does or doesn't fit.

## Issues

- Search existing issues first; duplicates get linked and closed.
- For spec ambiguity: quote the exact text, describe the two readings, and
  say which one your implementation chose and why.
- For bugs in the reference implementation or conformance suite: include
  versions, a minimal reproduction, and expected vs. actual behavior.
- One topic per issue. Protocol-design debates belong in issues/discussions
  so the reasoning stays public and searchable.

## Pull requests

- Keep PRs focused: one change, one rationale. Link the issue or proposal
  it implements.
- Spec changes must state their compatibility impact: does this break
  existing Draft 0.1 implementations, and does it need a version bump under
  the rules in [GOVERNANCE.md](GOVERNANCE.md)?
- Schema changes must include updated examples in [examples/](examples/)
  and, where behavior is testable, conformance cases in
  [conformance/](conformance/).
- Reference-implementation changes must pass existing tests and add tests
  for new behavior.
- Write commit messages that explain *why*, not just *what*.

## Licensing of contributions

By contributing, you agree your contributions are licensed under the same
terms as the project: Apache-2.0 for code and schemas (see
[LICENSE](LICENSE)); specification and documentation text is intended for
CC-BY. Don't contribute material you don't have the right to license this
way. There is no CLA.

## Community

All participation is covered by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Be direct about the work and generous with people; assume good faith;
criticize designs, not designers.
