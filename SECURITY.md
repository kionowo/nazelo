# Reporting a vulnerability

Email **security@kionowo.com**. Please do not open a public issue for a
vulnerability: the first people to read it would be the ones best placed to use
it.

Tell us what you did, what happened, and what you expected. The command, the
trust level and backend it ran at, the platform, and what the workload managed
to do are worth more than a description. Reproduce it on your own machine —
`docs/GETTING-STARTED.md` runs a first sandbox in a few minutes. **Do not test
against `api.nazelo.dev`**: it serves other people's organisations, and we
cannot tell your probe from an attack.

We will acknowledge your report, tell you whether we can reproduce it, and say
what we intend to do. If we disagree that it is a vulnerability we will say why
rather than go quiet. We have no bounty programme and will not pretend
otherwise; we will credit you in the release notes if you want to be named.

## What this covers

The `nazelo` package and command in this repository. The latest release is the
only version that gets fixes — there is no maintained older branch, and a fix
lands in a new release rather than a patch to an old one.

## What is in scope, and what is already known

In scope: a workload that gets out of its sandbox further than the
documentation says its trust level contains; egress past the deny-all default
or past what a rule granted; a capability token forged, or honoured outside its
scope or after its expiry; a recorded event that says something was enforced
when it was not.

Not a vulnerability, because it is how the sandbox is built and documented:

- **Each trust level contains what the documentation says, and no more.** The
  native and TL1 backends are not virtual machines. `docs/REFERENCE.md` states
  what naZelo trusts in "What naZelo does NOT trust", and its "Limitations"
  section lists the rest; `docs/NATIVE-EXECUTION.md` does the same for the
  native backends. A limitation stated there is not a new finding.
- **naZelo runs on the host it protects.** Whoever controls that host can stop
  it, or run the workload without it.
- **The engine is source-available, not open source.** Reading it is allowed.
  The licence (`LICENSE`, BUSL-1.1) governs what you may do with it, and a
  licence question is not a security report — use the same address and say so.

## Keys and secrets

If you believe one of our keys or secrets has leaked — a signing key, a token
in a log — say so in the first line of the email. That is the one case where we
would rather be woken up.
