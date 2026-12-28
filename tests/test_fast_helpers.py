"""The test helpers in _fast.py that other tests lean on."""
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fast  # noqa: E402


class Quiesce(unittest.TestCase):
    def test_a_thread_that_is_starting_is_waited_for_not_joined_too_early(self):
        """threading.enumerate() lists a thread whose start() has not finished ("in limbo"), and join() raises on
        one: quiesce failed with "cannot join thread before it is started" under load (test_e2e.Prewarm and
        others, now and then in CI). Put a broker-named thread in that state, start it a moment later, and
        quiesce must wait for it to finish."""
        ran = threading.Event()
        t = threading.Thread(target=lambda: (time.sleep(0.02), ran.set()), name="Thread-99 (run)")
        with threading._active_limbo_lock:
            threading._limbo[t] = t     # where Thread.start() keeps it until the new thread runs
        self.addCleanup(self._unlimbo, t)
        self.assertIn(t, threading.enumerate())                 # premise: it is listed although not started

        def start_later():
            time.sleep(0.05)
            self._unlimbo(t)
            t.start()
        starter = threading.Thread(target=start_later, name="starter")
        starter.start()
        self.addCleanup(starter.join, 5)
        _fast.quiesce(timeout=5)
        self.assertTrue(ran.is_set())                           # it waited for the thread, not just past it
        self.assertFalse(t.is_alive())


    @staticmethod
    def _unlimbo(t):
        with threading._active_limbo_lock:
            threading._limbo.pop(t, None)


if __name__ == "__main__":
    unittest.main()
