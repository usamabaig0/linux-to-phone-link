"""Per-app notification burst throttle engine with injectable clock."""

from __future__ import annotations

import enum
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, Set


class ThrottleDecision(enum.Enum):
    ALLOW = "allow"
    SUMMARY = "summary"
    SUPPRESS = "suppress"


@dataclass
class _AppWindow:
    timestamps: Deque[float]
    suppressed_until: float = 0.0
    suppressed_count: int = 0
    summary_emitted: bool = False


class NotificationThrottleManager:
    """Prevents toast spam when a single phone app emits rapid bursts."""

    def __init__(
        self,
        window_sec: float = 10.0,
        burst_threshold: int = 5,
        cooldown_sec: float = 30.0,
        bypass_packages: Set[str] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.window_sec = window_sec
        self.burst_threshold = burst_threshold
        self.cooldown_sec = cooldown_sec
        self.bypass_packages = set(bypass_packages or set())
        self._clock = clock or time.monotonic
        self._apps: Dict[str, _AppWindow] = {}
        self._lock = threading.Lock()

    def evaluate(
        self,
        package_id: str,
        priority: int = 0,
        category: str = "",
    ) -> tuple[ThrottleDecision, int]:
        """Returns (decision, suppressed_count_for_summary)."""
        if (
            package_id in self.bypass_packages
            or category in ("call", "alarm", "otp")
            or priority >= 2
        ):
            return ThrottleDecision.ALLOW, 0

        now = self._clock()
        with self._lock:
            win = self._apps.get(package_id)
            if win is None:
                win = _AppWindow(timestamps=deque())
                self._apps[package_id] = win

            if now < win.suppressed_until:
                win.suppressed_count += 1
                if not win.summary_emitted:
                    win.summary_emitted = True
                    return ThrottleDecision.SUMMARY, win.suppressed_count
                return ThrottleDecision.SUPPRESS, win.suppressed_count

            if win.suppressed_until > 0.0 and now >= win.suppressed_until:
                win.suppressed_until = 0.0
                win.suppressed_count = 0
                win.summary_emitted = False
                win.timestamps.clear()

            cutoff = now - self.window_sec
            while win.timestamps and win.timestamps[0] < cutoff:
                win.timestamps.popleft()

            if len(win.timestamps) >= self.burst_threshold:
                win.suppressed_until = now + self.cooldown_sec
                win.suppressed_count = 1
                win.summary_emitted = True
                return ThrottleDecision.SUMMARY, win.suppressed_count

            win.timestamps.append(now)
            return ThrottleDecision.ALLOW, 0
