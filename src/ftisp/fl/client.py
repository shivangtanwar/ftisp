from dataclasses import dataclass

import numpy as np

from ftisp.fl.accountant import dpsgd_schedule
from ftisp.fl.dp import dp_sgd_train
from ftisp.models.mlp import MLP, sgd_train


@dataclass
class TrainSettings:
    epochs: int
    lr: float
    batch_size: int
    # Per-sample DP-SGD (dp_mode="sample"); off by default, which is plain minibatch SGD.
    per_sample_dp: bool = False
    dp_clip: float = 1.0
    dp_sigma: float = 0.0


@dataclass
class Client:
    """An organization holding a private shard of flow records. Only its update leaves it.

    `holdout` reserves a fraction of the shard that the client does *not* train on. Those
    records are true non-members, drawn from the same distribution as the members, which is
    what a membership-inference attack must be measured against.
    """

    cid: int
    X: np.ndarray
    y: np.ndarray
    holdout: float = 0.0
    malicious = False

    @property
    def n_samples(self) -> int:
        return len(self.y)

    @property
    def n_members(self) -> int:
        return len(self.y) - int(len(self.y) * self.holdout)

    def members(self) -> tuple[np.ndarray, np.ndarray]:
        return self.X[: self.n_members], self.y[: self.n_members]

    def non_members(self) -> tuple[np.ndarray, np.ndarray]:
        return self.X[self.n_members :], self.y[self.n_members :]

    def local_update(
        self,
        model: MLP,
        theta: np.ndarray,
        settings: TrainSettings,
        rng: np.random.Generator,
        round_no: int,
    ) -> np.ndarray:
        X, y = self.members()
        # DP is a client-side measure: an attacker simply does not apply it.
        if settings.per_sample_dp and not self.malicious:
            q, steps = dpsgd_schedule(len(y), settings.batch_size, settings.epochs)
            trained = dp_sgd_train(
                model, theta, X, y, steps, q, settings.lr, settings.dp_clip, settings.dp_sigma, rng
            )
            return trained - theta
        trained = sgd_train(
            model, theta, X, y, settings.epochs, settings.lr, settings.batch_size, rng
        )
        return trained - theta
