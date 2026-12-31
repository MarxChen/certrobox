"""Result decision for a push (02 section 2.2), as pure functions (M4 WP-1).

Only a push whose precheck reached the service is rolled back: without the old certificate
seen over TLS, there is nothing to prove a rollback worked.

| Precheck       | What happened                         | Postcheck   | Outcome                   |
| -------------- | ------------------------------------- | ----------- | ------------------------- |
| target version | (nothing done)                        |             | already_current           |
| reachable      | upload, bind, commit ok               | new         | success                   |
| reachable      | upload, bind, commit ok               | not new     | ROLLBACK                  |
| unreachable    | upload, bind, commit ok               | new         | success_unverified_before |
| unreachable    | upload, bind, commit ok               | unreachable | unconfirmed               |
| unreachable    | upload, bind, commit ok               | old cert    | failed_not_rolled_back    |
| no address     | upload, bind, commit ok               |             | written_unconfirmed       |
| any            | upload / bind failed, binding as read |             | failed_unchanged          |
| reachable      | failed, binding may have changed      |             | ROLLBACK                  |
| other          | failed, binding may have changed      |             | unconfirmed               |

``failed_not_rolled_back`` and the two "may have changed" rows are W1-a 1 and 2; "not new"
includes not reachable after the push.

After a rollback: the old certificate back on every reachable address -> rolled_back,
anything else (not reachable, still the new one, the rollback call failed and nothing changed
back) -> rollback_failed.

Several servers sharing the certificate, each with its own address (M5 WP-4m). A rollback takes
the new certificate off all of them, so it happens only when none has it (decided 2026-12-26):

| Servers after the push                                            | Outcome               |
| ----------------------------------------------------------------- | --------------------- |
| none has the new certificate                                      | the table above, with |
|                                                                   | "reachable" when one  |
|                                                                   | server was            |
| some have it, the others did not answer before or after either    | success               |
| some have it, another answered before or after, but not with it   | partly_confirmed      |

Since M5 WP-4u the agent asks this table only what the SSL Checks say: while several servers use
the place, the setting read back from the device decides, as in a forced push (WP-4t). Anything
but a success is then ``written_unconfirmed`` with ``binding_verified``.
"""

from collections.abc import Sequence
from enum import StrEnum

from app.agent.protocol import Outcome, Verdict


class Next(StrEnum):
    ROLLBACK = "rollback"


Decision = Outcome | Next


def after_push(pre: Verdict | None, post: Verdict | None) -> Decision:
    """Upload, bind and commit went through. ``pre`` / ``post`` are None without an address.

    ``pre`` is the precheck's verdict against the *new* fingerprint, so only ``mismatch``
    (reachable, another certificate) and ``unreachable`` reach this point.
    """
    if pre is None or post is None:
        return Outcome.WRITTEN_UNCONFIRMED
    if pre is Verdict.UNREACHABLE:
        return {
            Verdict.MATCH: Outcome.SUCCESS_UNVERIFIED_BEFORE,
            Verdict.UNREACHABLE: Outcome.UNCONFIRMED,
            Verdict.MISMATCH: Outcome.FAILED_NOT_ROLLED_BACK,
        }[post]
    return Outcome.SUCCESS if post is Verdict.MATCH else Next.ROLLBACK


def together(verdicts: Sequence[Verdict]) -> Verdict | None:
    """One verdict for several servers, as ``app.agent.confirm.verdict`` does for the addresses
    of one name: those that did not answer count only when none did."""
    if not verdicts:
        return None
    if Verdict.MISMATCH in verdicts:
        return Verdict.MISMATCH
    return Verdict.MATCH if Verdict.MATCH in verdicts else Verdict.UNREACHABLE


def after_push_servers(checks: Sequence[tuple[Verdict, Verdict]]) -> Decision:
    """``after_push`` for (precheck, postcheck) of each server. One that already had the new
    certificate before the push (``match``) was reachable."""
    reachable = any(pre is not Verdict.UNREACHABLE for pre, _ in checks)
    if not any(post is Verdict.MATCH for _, post in checks):
        pre = Verdict.MISMATCH if reachable else Verdict.UNREACHABLE
        return after_push(pre if checks else None, together([post for _, post in checks]))
    others = [(pre, post) for pre, post in checks if post is not Verdict.MATCH]
    if any(pair != (Verdict.UNREACHABLE, Verdict.UNREACHABLE) for pair in others):
        return Outcome.PARTLY_CONFIRMED
    seen_before = any(
        pre is not Verdict.UNREACHABLE for pre, post in checks if post is Verdict.MATCH
    )
    return Outcome.SUCCESS if seen_before else Outcome.SUCCESS_UNVERIFIED_BEFORE


def after_error(pre: Verdict | None, binding_unchanged: bool) -> Decision:
    """A step failed. ``binding_unchanged``: the binding was read back after the failure and is
    what the precheck read (False when it changed, could not be read, or the failure came after
    the bind, e.g. the commit)."""
    if binding_unchanged:
        return Outcome.FAILED_UNCHANGED
    if pre is Verdict.MISMATCH:
        return Next.ROLLBACK
    return Outcome.UNCONFIRMED


def after_rollback(check: Verdict) -> Outcome:
    """``check`` is against the fingerprints the precheck saw (the old certificate)."""
    return Outcome.ROLLED_BACK if check is Verdict.MATCH else Outcome.ROLLBACK_FAILED
