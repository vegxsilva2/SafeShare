"""[0.2.1 · FIX 7] Tests for the GUI-free background runner."""
import unittest

import helpers  # noqa: F401  (sets up sys.path)
from safeshare.jpeg import JPEGFormatError, VerificationError
from safeshare.ui.worker import BackgroundRunner


class Recorder:
    def __init__(self):
        self.shown, self.finished, self.failed = [], [], []

    def drain(self, runner):
        return runner.drain(finish=self.finished.append, fail=self.failed.append)


def run(work, on_success=None):
    runner, rec = BackgroundRunner(), Recorder()
    thread = runner.submit(work, on_success or rec.shown.append, "all done")
    thread.join(5)
    rec.handled = rec.drain(runner)
    return runner, rec


class BackgroundRunnerTests(unittest.TestCase):
    def test_success_is_delivered_to_the_ui_thread_handler(self):
        _, rec = run(lambda: "result")
        self.assertEqual((rec.shown, rec.finished, rec.failed, rec.handled), (["result"], ["all done"], [], 1))

    def test_work_runs_off_the_calling_thread(self):
        import threading

        seen = []
        run(lambda: seen.append(threading.current_thread()))
        self.assertIsNot(seen[0], threading.current_thread())
        self.assertTrue(seen[0].daemon)

    def test_error_messages_are_built_immediately_and_survive_(self):
        # Regression guard for the 0.1.0 bug: the message must exist even though
        # the ``except`` variable is deleted when its block ends.
        cases = {
            "OSError": (OSError("disk exploded"), "disk exploded"),
            "JPEGFormatError": (JPEGFormatError("not a jpeg"), "not a jpeg"),
            "ValueError": (ValueError("bad value"), "bad value"),
        }
        for name, (error, expected) in cases.items():
            with self.subTest(name=name):
                def work(error=error):
                    raise error

                _, rec = run(work)
                self.assertEqual(rec.failed, [expected])
                self.assertEqual((rec.shown, rec.finished), ([], []))

    def test_verification_failure_says_nothing_was_saved(self):
        def work():
            raise VerificationError("image data differs")

        _, rec = run(work)
        self.assertIn("NOT saved", rec.failed[0])
        self.assertIn("image data differs", rec.failed[0])

    def test_unexpected_exceptions_are_reported_not_swallowed(self):
        def work():
            raise KeyError("boom")

        _, rec = run(work)
        self.assertIn("Unexpected error", rec.failed[0])
        self.assertIn("KeyError", rec.failed[0])

    def test_a_failing_success_handler_is_reported_and_does_not_block_the_queue(self):
        runner, rec = BackgroundRunner(), Recorder()

        def exploding(_value):
            raise RuntimeError("widget is gone")

        runner.submit(lambda: 1, exploding, "first").join(5)
        runner.submit(lambda: 2, rec.shown.append, "second").join(5)
        handled = rec.drain(runner)
        self.assertEqual(handled, 2)
        self.assertEqual(rec.shown, [2])                  # the second result was still processed
        self.assertEqual(rec.finished, ["second"])        # "first" never reports success
        self.assertEqual(len(rec.failed), 1)
        self.assertIn("Unexpected error while showing the result", rec.failed[0])
        self.assertIn("widget is gone", rec.failed[0])

    def test_results_keep_their_order_and_drain_empties_the_queue(self):
        runner, rec = BackgroundRunner(), Recorder()
        for n in range(5):
            runner.submit(lambda n=n: n, rec.shown.append, f"s{n}").join(5)
        self.assertEqual(rec.drain(runner), 5)
        self.assertEqual(rec.shown, [0, 1, 2, 3, 4])
        self.assertEqual(rec.drain(runner), 0)


if __name__ == "__main__":
    unittest.main()
