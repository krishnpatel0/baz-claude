import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

from baz import api


def test_parallel_agents_never_pass_the_limit(tmp_path):
    ledger = tmp_path / "slots.db"
    began = time.time()

    def take(_):
        api.wait(ledger, limit=5, window=1.0)
        return time.time()

    with ThreadPoolExecutor(12) as pool:
        times = sorted(pool.map(take, range(18)))
    # 18 requests at 5 a second need three full waits; the seventh is never within a window of the first.
    assert times[-1] - began >= 2.9
    assert all(later - first > 0.8 for first, later in zip(times, times[5:], strict=False))


def test_old_slots_are_forgotten(tmp_path):
    ledger = tmp_path / "slots.db"
    for _ in range(3):
        api.wait(ledger, limit=3, window=0.2)
    time.sleep(0.25)
    assert api.wait(ledger, limit=3, window=0.2) < 0.15
    assert sqlite3.connect(ledger).execute("SELECT count(*) FROM slots").fetchone() == (1,)
