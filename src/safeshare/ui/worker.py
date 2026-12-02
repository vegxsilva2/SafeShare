"""Background work for the desktop UI, with no GUI imports.

[0.2.1 · FIX 7] This logic used to live inside the Tk window class, which made
it impossible to test without a display and hid two weaknesses:

* A result handler that raised an exception ended the polling loop for good
  (the call that re-arms the timer was never reached), leaving the window
  "busy" forever with its buttons disabled.
* One failing handler also stopped the processing of any later results.

Keeping it here, free of ``tkinter``/``customtkinter``, means it runs (and is
tested) on every platform and in CI.
"""
from __future__ import annotations

import queue
import threading
from typing import Any, Callable

from safeshare.jpeg import JPEGFormatError, VerificationError


class BackgroundRunner:
    """Run blocking work on a thread; collect results for the UI thread.

    Worker threads never touch the GUI. They put an outcome on a queue and the
    UI thread calls :meth:`drain` from a timer.
    """

    def __init__(self) -> None:
        self._results: queue.Queue = queue.Queue()

    def submit(self, work: Callable[[], Any], on_success: Callable[[Any], None], status: str) -> threading.Thread:
        """Run ``work()`` on a daemon thread. Returns the thread (handy for tests)."""

        def runner() -> None:
            # The message is built right here, inside the ``except`` block. (The
            # original 0.1.0 UI built it in a lambda that ran later, after Python
            # had already deleted ``exc``: NameError instead of the error dialog.
            # 0.2.0 fixed that; this keeps it fixed and now testable.)
            try:
                outcome = ("ok", work(), on_success, status)
            except VerificationError as exc:
                outcome = (
                    "error",
                    f"The sanitized copy failed verification and was NOT saved.\n\n{exc}",
                    None,
                    "",
                )
            except (OSError, JPEGFormatError, ValueError) as exc:
                outcome = ("error", str(exc), None, "")
            except Exception as exc:  # never let a worker die silently
                outcome = ("error", f"Unexpected error: {exc!r}", None, "")
            self._results.put(outcome)

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        return thread

    def drain(self, finish: Callable[[str], None], fail: Callable[[str], None]) -> int:
        """Handle every queued outcome; return how many were handled.

        ``finish(status)`` is called after a successful result was shown and
        ``fail(message)`` for any error, including an exception raised by the
        success handler itself. A handler that raises never prevents the rest
        of the queue from being processed.
        """
        handled = 0
        while True:
            try:
                kind, payload, on_success, status = self._results.get_nowait()
            except queue.Empty:
                return handled
            handled += 1
            if kind == "ok":
                try:
                    on_success(payload)
                except Exception as exc:
                    fail(f"Unexpected error while showing the result: {exc!r}")
                    continue
                finish(status)
            else:
                fail(payload)
