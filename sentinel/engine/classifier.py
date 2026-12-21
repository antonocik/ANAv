from __future__ import annotations

import math
import random
import threading

from .features import FEATURE_META, FEATURES


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    exp = math.exp(z)
    return exp / (1.0 + exp)


def _benign_sample(rng: random.Random) -> dict[str, float]:
    return {
        "rate": _clamp(rng.betavariate(1.3, 7.0)),
        "error_ratio": _clamp(rng.betavariate(1.2, 6.0)),
        "path_diversity": _clamp(rng.betavariate(1.5, 4.0)),
        "payload_entropy": _clamp(rng.gauss(0.45, 0.12)),
        "payload_risk": _clamp(rng.betavariate(0.7, 12.0)),
        "payload_len": _clamp(rng.betavariate(1.5, 5.0)),
        "ua_novel": 1.0 if rng.random() < 0.08 else 0.0,
        "off_hours": 1.0 if rng.random() < 0.2 else 0.0,
        "sensitive_target": 1.0 if rng.random() < 0.06 else 0.0,
        "bytes_out": _clamp(rng.betavariate(1.4, 6.0)),
        "method_risk": _clamp(rng.betavariate(1.2, 6.0)),
        "ip_reputation": 1.0 if rng.random() < 0.03 else 0.0,
    }


def _malicious_sample(rng: random.Random) -> dict[str, float]:
    return {
        "rate": _clamp(rng.betavariate(4.0, 2.5)),
        "error_ratio": _clamp(rng.betavariate(3.5, 2.0)),
        "path_diversity": _clamp(rng.betavariate(3.0, 2.0)),
        "payload_entropy": _clamp(rng.gauss(0.7, 0.15)),
        "payload_risk": _clamp(rng.betavariate(3.0, 2.0)),
        "payload_len": _clamp(rng.betavariate(3.0, 2.0)),
        "ua_novel": 1.0 if rng.random() < 0.6 else 0.0,
        "off_hours": 1.0 if rng.random() < 0.5 else 0.0,
        "sensitive_target": 1.0 if rng.random() < 0.65 else 0.0,
        "bytes_out": _clamp(rng.betavariate(2.5, 2.0)),
        "method_risk": _clamp(rng.betavariate(2.5, 2.0)),
        "ip_reputation": 1.0 if rng.random() < 0.5 else 0.0,
    }


def synthetic_dataset(size: int, seed: int = 7) -> tuple[list[dict[str, float]], list[int]]:
    rng = random.Random(seed)
    samples: list[dict[str, float]] = []
    labels: list[int] = []
    for _ in range(size):
        malicious = rng.random() < 0.45
        if malicious:
            sample = _benign_sample(rng) if rng.random() < 0.18 else _malicious_sample(rng)
        else:
            sample = _malicious_sample(rng) if rng.random() < 0.10 else _benign_sample(rng)
        samples.append(sample)
        labels.append(1 if malicious else 0)
    return samples, labels


class ThreatModel:
    """Regresi logistik on-device yang dilatih ulang dari umpan balik analis."""

    def __init__(self, seed: int = 7) -> None:
        self._lock = threading.Lock()
        self._rng = random.Random(seed)
        self.weights = {name: 0.0 for name in FEATURES}
        self.bias = 0.0
        self.mean = {name: 0.5 for name in FEATURES}
        self.std = {name: 0.25 for name in FEATURES}
        self.online_updates = 0
        self.training_samples = 0
        self.training_accuracy = 0.0
        self.feedback_confirmed = 0
        self.feedback_false_positive = 0
        self._train()

    def _standardize_fit(self, samples: list[dict[str, float]]) -> None:
        for name in FEATURES:
            values = [s[name] for s in samples]
            mean = sum(values) / len(values)
            variance = sum((v - mean) ** 2 for v in values) / len(values)
            self.mean[name] = mean
            self.std[name] = max(math.sqrt(variance), 1e-3)

    def _z(self, features: dict[str, float]) -> dict[str, float]:
        return {name: (features[name] - self.mean[name]) / self.std[name] for name in FEATURES}

    def _train(self) -> None:
        train, labels = synthetic_dataset(3000, seed=7)
        test, test_labels = synthetic_dataset(900, seed=99)
        self._standardize_fit(train)
        lr, l2, epochs = 0.4, 1e-4, 200

        for _ in range(epochs):
            grad = {name: 0.0 for name in FEATURES}
            grad_bias = 0.0
            for sample, label in zip(train, labels):
                z = self._z(sample)
                pred = _sigmoid(sum(self.weights[n] * z[n] for n in FEATURES) + self.bias)
                error = pred - label
                for name in FEATURES:
                    grad[name] += error * z[name]
                grad_bias += error
            scale = 1.0 / len(train)
            for name in FEATURES:
                self.weights[name] -= lr * (grad[name] * scale + l2 * self.weights[name])
            self.bias -= lr * grad_bias * scale

        correct = sum(
            1 for sample, label in zip(test, test_labels)
            if (self.predict(sample)[0] >= 0.5) == bool(label)
        )
        self.training_samples = len(train)
        self.training_accuracy = round(correct / len(test), 4)

    def predict(self, features: dict[str, float]) -> tuple[float, list[dict]]:
        with self._lock:
            z = self._z(features)
            logit = sum(self.weights[name] * z[name] for name in FEATURES) + self.bias
            probability = _clamp(_sigmoid(logit), 0.001, 0.999)
            contributions = [
                {
                    "feature": name,
                    "label": FEATURE_META[name],
                    "value": round(features[name], 4),
                    "contribution": round(self.weights[name] * z[name], 4),
                }
                for name in FEATURES
            ]
            contributions.sort(key=lambda item: item["contribution"], reverse=True)
            return round(probability, 4), contributions[:4]

    def learn(self, features: dict[str, float], label: int, lr: float = 0.05) -> float:
        """Satu langkah SGD dari umpan balik analis; mengembalikan probabilitas baru."""
        with self._lock:
            z = self._z(features)
            probability = _clamp(_sigmoid(sum(self.weights[n] * z[n] for n in FEATURES) + self.bias),
                                 0.001, 0.999)
            error = probability - label
            for name in FEATURES:
                self.weights[name] -= lr * (error * z[name] + 1e-4 * self.weights[name])
            self.bias -= lr * error
            self.online_updates += 1
            if label == 1:
                self.feedback_confirmed += 1
            else:
                self.feedback_false_positive += 1
            updated = _clamp(_sigmoid(sum(self.weights[n] * z[n] for n in FEATURES) + self.bias),
                             0.001, 0.999)
            return round(updated, 4)

    def info(self) -> dict:
        feedback_total = self.feedback_confirmed + self.feedback_false_positive
        return {
            "kind": "logistic-regression (on-device)",
            "version": f"lr-{self.online_updates}",
            "features": FEATURES,
            "training_samples": self.training_samples,
            "holdout_accuracy": self.training_accuracy,
            "online_updates": self.online_updates,
            "feedback_total": feedback_total,
            "feedback_confirmed": self.feedback_confirmed,
            "feedback_false_positive": self.feedback_false_positive,
            "precision": (round(self.feedback_confirmed / feedback_total, 4)
                          if feedback_total else None),
            "top_weights": sorted(
                ({"feature": name, "weight": round(weight, 3)}
                 for name, weight in self.weights.items()),
                key=lambda item: abs(item["weight"]), reverse=True,
            )[:6],
        }
