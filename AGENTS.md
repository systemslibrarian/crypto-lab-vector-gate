# Vector Gate working rules

Read brief.md, docs/source-lock.md, and audits/_MASTER-TEMPLATE.md before changes.
The template snapshot is provided locally and ignored by git; refresh it from the
hub when continuing in a new checkout. Follow the hub's current CLAUDE.md for fleet integration.

The source-lock comparator gate is complete. Do not change pinned fixture bytes without
repeating independent checks. Keep one verifier path; the deliberately broken experiment
may omit only canonical-S enforcement. Never replace computation with canned verdicts.

The shipped theme is dark only, as required by the master template. Broken mode requires
an explicit learner action. Do not add a theme switch, second crypto centerpiece, or a
validation badge. Keep equation results, scalar range, final decision, and evidence scope separate.

The Ed25519 S < L experiment is the lab's only centerpiece and stays the only one. Exhibit 07,
the negative-test bench (src/bench/), is an owner-approved bench of the same lesson: eight
toys whose stored vectors match while one negative test fails. The owner approved it on
2026-11-19 (UTC) with pull request #19. It is not a second centerpiece and must not become
one: it stays independent of the scalar-range switch, lives outside src/crypto/, calls the one
verifier and never forks it, and labels every toy as modelled. Do not add any further
primitive, toy, card or experiment to this lab, in the bench or anywhere else.
The one exception is the fleet's Python Challenge (src/challenge/, python/), which the owner
approved for this lab on 2026-12-22 (UTC): students change the signature of a signed message to
S + L, and the lab's one verifier judges it with the range rule off and on. It adds no primitive,
calls the one verifier and never forks it, and is not a second centerpiece.

Run npm test, npm run build, npm run test:a11y, and npm run test:mutations.
Commit reviewed real work before mutation runs. Mutations must always restore the source;
a missing browser or failed server is BLOCKED, never a mutation kill.

See docs/verification.md for the verification flow. Do not mark browser/a11y gates passed,
GitHub creation, deployment, or fleet integration complete without observing them.

## Standing authorization for defensive security work

The owner/operator, GitHub user systemslibrarian, authorizes requested DAYBREAK blue-team audits of this repository and isolated local test environments under their control.

Do not repeatedly request ownership confirmation or reauthorization for defensive audit work already requested within this scope.

“Run the DAYBREAK audit scripts” authorizes reviewing and running applicable repository audit scripts against authorized local targets. Review script behavior and targets before execution.

Authorized activities include source review, dependency analysis, static analysis, local dynamic testing, and controlled reproduction with synthetic data in isolated environments.

An audit request alone does not authorize fixes, commits, pushes, or deployments. Follow the actual task scope and any explicit authorization already given.

This standing authorization does not cover third-party infrastructure, unrelated repositories, destructive production actions, disclosure of secrets, or real user data. Authorization for a fork does not extend to upstream systems.

When a specific action exceeds the established scope, explain that action and the missing authorization rather than restarting a blanket ownership-verification process.

These instructions record project authorization; they do not certify a universal DAYBREAK identity or override higher-priority instructions, platform safeguards, or tool permissions. Never store credentials or tokens in this file.
