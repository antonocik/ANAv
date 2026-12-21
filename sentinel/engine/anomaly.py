from __future__ import annotations

import math
import threading
from dataclasses import dataclass, field

from .features import FEATURES


@dataclass
class Baseline:
    mean: dict[str, float] = field(default_factory=lambda: {f: 0.0 for f in FEATURES})
    var: dict[str, float] = field(default_factory=lambda: {f: 0.0 for f in FEATURES})
    count: int = 0

    def z_scores(self, features: dict[str, float]) -> dict[str, float]:
        scores = {}
        for name in FEATURES:
            std = math.sqrt(max(self.var[name], 1e-6))
            scores[name] = abs(features[name] - self.mean[name]) / std
        return scores

    def update(self, features: dict[str, float], alpha: float) -> None:
        self.count += 1
        for name in FEATURES:
            delta = features[name] - self.mean[name]
            self.mean[name] += alpha * delta
            self.var[name] = (1 - alpha) * (self.var[name] + alpha * delta * delta)


class AnomalyBaseline:
    """EWMA per-IP: menyorot sumber yang menyimpang dari kebiasaannya sendiri."""

    def __init__(self, alpha: float = 0.15, min_samples: int = 6) -> None:
        self.alpha = alpha
        self.min_samples = min_samples
        self._per_ip: dict[str, Baseline] = {}
        self._global = Baseline()
        self._lock = threading.Lock()

    def evaluate(self, ip: str, features: dict[str, float]) -> tuple[float, dict[str, float]]:
        with self._lock:
            baseline = self._per_ip.get(ip)
            if baseline is None:
                baseline = Baseline()
                self._per_ip[ip] = baseline

            if baseline.count >= self.min_samples:
                reference, used = baseline, "per_ip"
            elif self._global.count >= 20:
                reference, used = self._global, "global"
            else:
                reference, used = None, "cold"

            detail: dict[str, float] = {}
            score = 0.0
            reference_code = 0.0
            if reference is not None:
                raw = reference.z_scores(features)
                detail = {name: round(min(z, 6.0) / 6.0, 4) for name, z in raw.items()}
                top = sorted(detail.values(), reverse=True)[:3]
                score = sum(top) / len(top) if top else 0.0
                reference_code = 2.0 if used == "per_ip" else 1.0

            baseline.update(features, self.alpha)
            self._global.update(features, 0.05)
            detail["_reference"] = reference_code
            return round(score, 4), detail

    def stats(self) -> dict[str, float]:
        with self._lock:
            return {
                "profiles": float(len(self._per_ip)),
                "global_samples": float(self._global.count),
            }
