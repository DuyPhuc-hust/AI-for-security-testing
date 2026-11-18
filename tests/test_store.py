import threading

from secai.models import Policy
from secai.store import Store


def _policy(i):
    return Policy(id="ignored", title=f"p{i}", requirement="r", applies_to=["code"])


def test_concurrent_add_policy_never_assigns_the_same_id_twice(tmp_path):
    """Found by review, 2026-11-18: next_policy_id() and the INSERT in add_policy() used to run in two separate
    _db() lock scopes, so two near-simultaneous calls could both compute the same next id and the second INSERT
    would fail on the id PRIMARY KEY. They must share one locked scope."""
    store = Store(tmp_path / "s.db")
    ids: list[str] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def worker(i):
        try:
            result = store.add_policy(_policy(i), "custom")
            with lock:
                ids.append(result["id"])
        except Exception as e:
            with lock:
                errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert len(ids) == len(set(ids)) == 20
