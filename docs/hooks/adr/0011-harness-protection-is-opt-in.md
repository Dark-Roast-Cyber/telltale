# ADR 0011: Protecting a harness's own files is a second opt-in

Status: Accepted. Supersedes the first rejected item of
[ADR 0009](0009-tamper-prevention-is-opt-in.md), which kept every
self-protection rule returned under enforcement.

## Context

The self-protection rules (`tth.tamper.*`) are about two things: Telltale's own
binary, state and configuration, and the harnesses, that is, their files, their
directories and how they are launched. `hooks.mode: enforce` returned the verdicts
of both.

People who work with coding agents change the second kind all day: skills, agent
definitions, settings, backups, `.gitignore`, a nested run. Measured with
the synthetic calls of a [test table](../../../crates/telltale/tests/hooks/harness-protection.tsv): 194 harmless
ones, which cannot turn a hook off, and 44 that tamper. (40 more touch what turns a hook
on and are not counted here.)

| Returned | Harmless calls stopped, of 194 | Tampering calls let through, of 44 |
| --- | --- | --- |
| All rules (`strict` below) | 59 (43 asked, 16 denied) | 4 |
| Without the harness rules that only ask (`standard`) | 16 (2 asked, 14 denied) | 7 |
| Without the harness rules (`monitor`) | 3 (2 asked, 1 denied) | 35 |

An operator who turned enforcement on to stop risky calls got that friction with it,
and on a harness that cannot ask, every ask is a deny.

## Decision

1. **Blocking is opted in to, for each purpose.** `hooks.mode: enforce` returns the
   verdicts of detections and of the rules about Telltale itself.
   `hooks.harness_protection` decides about the rules on harnesses, and has an effect
   only under `enforce`:

   | Level | Findings about a harness |
   | --- | --- |
   | `monitor` (default) | Recorded only |
   | `standard` | Returned if the rule denies on its own, recorded if it only asks |
   | `strict` | Returned, as before this setting |

2. **What is recorded does not count.** The call's verdict is that of its other rules.
   A recorded finding adds nothing to a session score, a rolling window, the count of
   denials or a chain, in that call or a later one. It is left out of the reason and
   of what a grant covers.
3. **The record needs no new field.** `rule_ids` and `action_score` have every finding,
   and `verdict` and `basis` are about what counted. So a `tth.tamper.` rule and a score at
   the threshold beside `verdict: allow` tell such a call. A field of its own would make
   every strict reader already released reject each of these records.
4. **A rule says in its document which group it is in**, with the tag
   `harness-protection`. Seven rules that covered both were split; the names of the
   harness halves are unchanged, and a policy that lists rules by name needs the
   new ones. The group goes by the rule's name, so a rule that replaces a bundled one
   stays in its group, and the tag does nothing on an operator's own rule.
5. **The lock keeps its meaning.** Under `hooks.tamper_prevention.enabled: true` an
   unset level is `strict`, and an explicit lower one is invalid configuration.

## Why the rejected item is accepted now

ADR 0009 rejected recording these rules under enforcement because an enforcing
installation would lose denials on upgrade with nothing on screen. Two things weigh
more. Blocking someone's work is something an organization asks for, and `enforce`
alone does not say that a harness's files are meant. And the cost was not known then:
three in ten harmless calls on an agent's own files were stopped. The upgrade is not
silent: the changelog and `telltale hooks check` name the level, and one line restores
the old behavior. The denials of writes to Telltale's own configuration, which the
rejected item was about, stay at every level.

## Rejected

- **`standard` as the default.** It keeps most of the denials and still stops 14 of
  the harmless calls, for an operator who asked only for `enforce`.
- **Turning the rules off by default.** The tampering would then leave no record.
- **Subtracting a recorded rule's points from the score.** A chain that needs the rule
  would still count. The evaluation reports the score without the rules instead.

## Consequences

- Strict readers from before this change read these records, with two rare exceptions,
  which they reject as `inconsistent_verdict` or `inconsistent_grant`: a rolling window
  decided a call whose score a recorded finding raised above what the window holds, or a
  grant covered a call that a recorded rule matched too. The reader now requires a window
  of an enforced call to hold only what counted in any case, the call's rules but not its
  chains and `tth.tamper.` rules, and a grant to cover at least one rule outside
  `tth.tamper.`.
- An enforcing installation that sets nothing no longer denies changes to harness
  files, or launches without hooks. `hooks.harness_protection: strict` restores it.
- At `monitor` an agent can turn off the hook that watches it: that is recorded, not
  stopped. An organization that relies on the hook as a control sets `standard` or
  `strict`, or keeps the hook in managed settings the agent cannot write.
- The points are left out of the session's counted score in detect-only mode too, so a
  session that is switched to enforcement does not start from them. The verdict
  recorded for such a call itself is still the one all rules reach.
