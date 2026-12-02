import numpy as np


def _softmax(z: np.ndarray) -> np.ndarray:
    """Numerically stable: DP noise can push weights large enough to overflow exp()."""
    z = z - z.max(axis=1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(axis=1, keepdims=True)


class MLP:
    """ReLU multilayer perceptron whose parameters live in one flat float32 vector.

    A flat vector is what federated aggregation, DP clipping, secure-aggregation masking
    and the attacks all operate on, so the model never hides its weights in objects.
    """

    def __init__(self, sizes: list[int]):
        self.sizes = list(sizes)
        self.shapes = list(zip(self.sizes[:-1], self.sizes[1:]))
        self.n_params = sum(i * o + o for i, o in self.shapes)

    def init(self, rng: np.random.Generator) -> np.ndarray:
        parts = []
        for fan_in, fan_out in self.shapes:
            parts.append(rng.normal(0.0, np.sqrt(2.0 / fan_in), fan_in * fan_out))
            parts.append(np.zeros(fan_out))
        return np.concatenate(parts).astype(np.float32)

    def _layers(self, theta: np.ndarray) -> list[tuple[np.ndarray, np.ndarray]]:
        layers, at = [], 0
        for fan_in, fan_out in self.shapes:
            W = theta[at : at + fan_in * fan_out].reshape(fan_in, fan_out)
            at += fan_in * fan_out
            b = theta[at : at + fan_out]
            at += fan_out
            layers.append((W, b))
        return layers

    def logits(self, theta: np.ndarray, X: np.ndarray) -> np.ndarray:
        layers = self._layers(theta)
        h = X.astype(np.float64)
        for W, b in layers[:-1]:
            h = np.maximum(h @ W + b, 0.0)
            np.clip(h, -1e12, 1e12, out=h)
        W, b = layers[-1]
        return h @ W + b

    def predict_proba(self, theta: np.ndarray, X: np.ndarray) -> np.ndarray:
        return _softmax(self.logits(theta, X))

    def predict(self, theta: np.ndarray, X: np.ndarray) -> np.ndarray:
        return self.logits(theta, X).argmax(axis=1)

    def per_sample_loss(self, theta: np.ndarray, X: np.ndarray, y: np.ndarray) -> np.ndarray:
        p = self.predict_proba(theta, X)
        return -np.log(np.clip(p[np.arange(len(y)), y], 1e-12, None))

    def loss_and_grad(
        self, theta: np.ndarray, X: np.ndarray, y: np.ndarray
    ) -> tuple[float, np.ndarray]:
        layers = self._layers(theta)
        acts = [X.astype(np.float64)]
        for W, b in layers[:-1]:
            acts.append(np.maximum(acts[-1] @ W + b, 0.0))
            np.clip(acts[-1], -1e12, 1e12, out=acts[-1])
        W, b = layers[-1]
        p = _softmax(acts[-1] @ W + b)
        n = len(y)
        loss = float(-np.log(np.clip(p[np.arange(n), y], 1e-12, None)).mean())

        delta = p
        delta[np.arange(n), y] -= 1.0
        delta /= n
        grads = []
        for i in range(len(layers) - 1, -1, -1):
            W, _ = layers[i]
            grads.append((delta.sum(axis=0), acts[i].T @ delta))
            if i > 0:
                delta = (delta @ W.T) * (acts[i] > 0)
        flat = []
        for gb, gW in reversed(grads):
            flat.append(gW.ravel())
            flat.append(gb)
        return loss, np.concatenate(flat).astype(np.float32)

    # --- per-example gradients, for DP-SGD -------------------------------------------------
    # The gradient of example n's loss w.r.t. layer i is an outer product a_n (x) d_n (weights)
    # plus d_n (bias), where a_n is the layer input and d_n the back-propagated error. These
    # helpers are vectorised over the batch; nothing loops over examples.

    def _per_example_factors(
        self, theta: np.ndarray, X: np.ndarray, y: np.ndarray
    ) -> list[tuple[np.ndarray, np.ndarray]]:
        """(a, d) per layer, first layer first: per-example dL_n/dW = a[n] outer d[n]."""
        layers = self._layers(theta)
        acts = [X.astype(np.float64)]
        for W, b in layers[:-1]:
            acts.append(np.maximum(acts[-1] @ W + b, 0.0))
            np.clip(acts[-1], -1e12, 1e12, out=acts[-1])
        W, b = layers[-1]
        delta = _softmax(acts[-1] @ W + b)
        delta[np.arange(len(y)), y] -= 1.0  # not divided by n: each row is one example's loss
        factors = []
        for i in range(len(layers) - 1, -1, -1):
            factors.append((acts[i], delta))
            if i > 0:
                delta = (delta @ layers[i][0].T) * (acts[i] > 0)
        return factors[::-1]

    def per_example_grads(self, theta: np.ndarray, X: np.ndarray, y: np.ndarray) -> np.ndarray:
        """(n, n_params) matrix of per-example gradients, in the flat parameter layout."""
        flat = []
        for a, d in self._per_example_factors(theta, X, y):
            flat.append(np.einsum("ni,no->nio", a, d).reshape(len(y), -1))
            flat.append(d)
        return np.concatenate(flat, axis=1)

    def clipped_grad_sum(
        self, theta: np.ndarray, X: np.ndarray, y: np.ndarray, max_norm: float
    ) -> np.ndarray:
        """Sum over the batch of per-example gradients, each clipped to L2 norm `max_norm`.

        Equal to clipping the rows of `per_example_grads` and summing, but never materialises
        that matrix: ||a (x) d||^2 = ||a||^2 ||d||^2, so per-example norms come from the
        factors, and the clipped sum is a reweighted ordinary backward pass.
        """
        factors = self._per_example_factors(theta, X, y)
        sq = np.zeros(len(y))
        for a, d in factors:
            dd = (d * d).sum(axis=1)
            sq += (a * a).sum(axis=1) * dd + dd
        scale = np.minimum(1.0, max_norm / np.maximum(np.sqrt(sq), 1e-12))
        flat = []
        for a, d in factors:
            ds = d * scale[:, None]
            flat.append((a.T @ ds).ravel())
            flat.append(ds.sum(axis=0))
        return np.concatenate(flat)


def sgd_train(
    model: MLP,
    theta: np.ndarray,
    X: np.ndarray,
    y: np.ndarray,
    epochs: int,
    lr: float,
    batch_size: int,
    rng: np.random.Generator,
) -> np.ndarray:
    theta = theta.copy()
    for _ in range(epochs):
        order = rng.permutation(len(y))
        for start in range(0, len(y), batch_size):
            batch = order[start : start + batch_size]
            _, grad = model.loss_and_grad(theta, X[batch], y[batch])
            theta -= lr * grad
    return theta
