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
"""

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
