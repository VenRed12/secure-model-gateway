from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field


@dataclass
class WindowCounter:
    max_events: int
    window_seconds: int = 60
    events: deque[float] = field(default_factory=deque)

    def allow(self) -> bool:
        now = time.time()
        while self.events and now - self.events[0] > self.window_seconds:
            self.events.popleft()
        if len(self.events) >= self.max_events:
            return False
        self.events.append(now)
        return True


class InMemoryRateLimiter:
    def __init__(self, per_client_limit: int, global_limit: int):
        self.global_counter = WindowCounter(global_limit)
        self.client_counters: dict[str, WindowCounter] = defaultdict(lambda: WindowCounter(per_client_limit))

    def allow(self, client_id: str) -> tuple[bool, str | None]:
        if not self.global_counter.allow():
            return False, "Global rate limit exceeded"
        if not self.client_counters[client_id].allow():
            return False, "Client rate limit exceeded"
        return True, None
