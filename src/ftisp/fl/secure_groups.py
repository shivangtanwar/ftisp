"""Secure groups: catching cheaters without seeing anyone's update.

Plain secure aggregation shows the server only the total of all updates, so no robust defense
can run. Here the server instead shuffles the organizations into random pairs every round and
secure-aggregates each pair separately: it sees each pair's average, never one organization's
update.

A pair holding a cheater looks odd. Pairs are reshuffled every round, so a cheater sits in an
odd pair every round, while an honest organization does only when it is unlucky. Each
organization's suspicion is the average oddness of its recent pairs (group testing). When one
organization's suspicion stands far above everyone else's, it is kicked out, and everyone's
evidence is reset, since it was polluted by the organization just removed. It stops after
`max_kicks`, the same assumed attacker count Krum uses: once the cheaters are gone, whichever
honest organization has the most unusual data would otherwise always look most suspicious.

Privacy cost: the server learns pair sums instead of the federation's total, so a server that
colludes with one member of a pair learns the other member's update.
"""

from collections import deque

import numpy as np

from ftisp.eval.metrics import outlier_scores

WINDOW = 6        # suspicion averages the last WINDOW rounds of evidence
MIN_EVIDENCE = 3  # rounds of evidence every active organization needs before anyone is kicked
MIN_SCORE = 5.0   # suspicion (mean robust z of one's groups) needed to be kicked
MIN_ACTIVE = 3


def _robust_z(values: np.ndarray) -> np.ndarray:
    med = np.median(values)
    mad = 1.4826 * np.median(np.abs(values - med))
    return (values - med) / max(mad, 1e-12)


def make_groups(active: list[int], size: int, rng: np.random.Generator) -> list[list[int]]:
    """Random groups of `size`; a short last group joins the one before it."""
    order = [int(i) for i in rng.permutation(active)]
    groups = [order[k : k + size] for k in range(0, len(order), size)]
    if len(groups) > 1 and len(groups[-1]) < size:
        last = groups.pop()
        groups[-1] = groups[-1] + last
    return groups


class GroupDetective:
    def __init__(self, n_clients: int, warmup: int, max_kicks: int):
        self.warmup = warmup
        self.kicks_left = max_kicks
        self.evidence = [deque(maxlen=WINDOW) for _ in range(n_clients)]

    def judge(self, group_means: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Oddness of each group (robust z of its distance from the median), and which groups
        to leave out of this round's aggregate."""
        dist, flagged = outlier_scores(group_means)
        return _robust_z(dist), flagged

    def suspicion(self, cid: int) -> float | None:
        ev = self.evidence[cid]
        return float(np.mean(ev)) if ev else None

    def observe(self, round_no: int, groups: list[list[int]], oddness: np.ndarray) -> int | None:
        """Record this round's evidence; return the organization to kick, if any."""
        if round_no <= self.warmup:
            return None
        for group, z in zip(groups, oddness):
            for cid in group:
                self.evidence[cid].append(float(z))
        active = [cid for group in groups for cid in group]
        if self.kicks_left <= 0 or len(active) <= MIN_ACTIVE or any(len(self.evidence[c]) < MIN_EVIDENCE for c in active):
            return None
        scores = np.array([self.suspicion(c) for c in active])
        top = int(np.argmax(scores))
        if _robust_z(scores)[top] > 3.0 and scores[top] > MIN_SCORE:
            for ev in self.evidence:
                ev.clear()  # every remaining score was polluted by the one being removed
            self.kicks_left -= 1
            return active[top]
        return None
