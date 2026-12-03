"""Kick out organizations that the server keeps flagging.

The outlier flag on its own is only a warning light: each round is judged alone, so an attacker
flagged in round 10 is welcomed back in round 11. This gives the server a memory. An organization
whose update is flagged `after` rounds in a row is removed from the federation for good.

Needs individual updates, so it cannot run under secure aggregation.
"""

from collections.abc import Sequence

MIN_ACTIVE = 3  # never shrink the federation below this, whatever the flags say


class Quarantine:
    def __init__(self, n_clients: int, after: int, warmup: int = 0):
        if after < 0 or warmup < 0:
            raise ValueError(f"quarantine_after and warmup must be >= 0; got {after}, {warmup}")
        self.after = after
        self.warmup = warmup
        self.streaks = [0] * n_clients
        self.kicked_in: dict[int, int] = {}  # client id -> round it was kicked out in

    @property
    def enabled(self) -> bool:
        return self.after > 0

    def active(self) -> list[int]:
        return [cid for cid in range(len(self.streaks)) if cid not in self.kicked_in]

    def kick(self, cid: int, round_no: int) -> None:
        self.kicked_in[cid] = round_no

    def observe(self, round_no: int, cids: Sequence[int], flagged: Sequence[bool]) -> list[int]:
        """Record this round's verdicts for the clients that took part; return those kicked out.

        A kick takes effect from the next round: this round's update was already aggregated.
        Flags during the warm-up rounds are not counted.
        """
        counts = round_no > self.warmup
        for cid, is_flagged in zip(cids, flagged):
            self.streaks[cid] = self.streaks[cid] + 1 if is_flagged and counts else 0
        if not self.enabled:
            return []
        due = [cid for cid in cids if self.streaks[cid] >= self.after]
        room = len(self.active()) - MIN_ACTIVE
        # If more are due than there is room for, kick the longest-flagged first.
        due = sorted(due, key=lambda cid: -self.streaks[cid])[: max(room, 0)]
        for cid in due:
            self.kicked_in[cid] = round_no
        return sorted(due)
