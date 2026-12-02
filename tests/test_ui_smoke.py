"""[0.2.1 · FIX 7] Headless smoke tests for the desktop window.

There is no display in CI and ``tkinter`` is not always installed, so the real
GUI libraries are replaced by tiny fakes that record what the window does:
labels keep their text, buttons keep their state, the text box keeps its
content and ``messagebox.showerror`` collects the messages.

What this checks is the *wiring* of ``safeshare/ui/app.py``: that every button
handler runs end to end against the real inspection/sanitization code, that
reports and statuses are updated, that errors become dialogs, that buttons are
given back, and that polling survives a failing handler. What it cannot check
is how the window *looks*; open it by hand once per release.
"""
import importlib
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import helpers
from helpers import fixture, insert_after_soi, segment


class FakeWidget:
    """Stands in for any customtkinter widget."""

    def __init__(self, *args, **kwargs):
        self.options = dict(kwargs)
        self.text = kwargs.get("text", "")
        self.value = None
        self.body = ""

    def configure(self, **kwargs):
        self.options.update(kwargs)
        if "text" in kwargs:
            self.text = kwargs["text"]

    def grid(self, *args, **kwargs):
        pass

    grid_columnconfigure = grid_rowconfigure = grid

    # segmented button / check box
    def set(self, value):
        self.value = value

    def get(self):
        return self.value

    def select(self):
        self.value = 1

    def deselect(self):
        self.value = 0

    # text box
    def delete(self, start, end):
        self.body = ""

    def insert(self, index, text):
        self.body = text


class FakeCTk(FakeWidget):
    def __init__(self):
        super().__init__()
        self.scheduled = []  # (milliseconds, callback) requested through .after()

    def title(self, *args):
        pass

    geometry = minsize = title

    def after(self, ms, callback):
        self.scheduled.append((ms, callback))

    def mainloop(self):
        pass


def make_fake_modules():
    ctk = types.ModuleType("customtkinter")
    ctk.CTk = FakeCTk
    for name in ("CTkFrame", "CTkLabel", "CTkButton", "CTkSegmentedButton", "CTkCheckBox", "CTkTextbox"):
        setattr(ctk, name, FakeWidget)
    ctk.CTkFont = lambda *args, **kwargs: object()
    ctk.set_appearance_mode = ctk.set_default_color_theme = lambda *args, **kwargs: None

    tk = types.ModuleType("tkinter")
    tk.END = "end"
    tk.filedialog = types.SimpleNamespace(askopenfilename=None, asksaveasfilename=None)
    tk.messagebox = types.SimpleNamespace(showerror=None)
    return ctk, tk


def load_app_module():
    ctk, tk = make_fake_modules()
    with mock.patch.dict(sys.modules, {"customtkinter": ctk, "tkinter": tk}):
        sys.modules.pop("safeshare.ui.app", None)
        module = importlib.import_module("safeshare.ui.app")
    return module


class UISmokeTests(unittest.TestCase):
    def setUp(self):
        self.module = load_app_module()

        def forget_fake_module():
            import safeshare.ui

            if hasattr(safeshare.ui, "app"):
                delattr(safeshare.ui, "app")  # do not leave the fake-bound module behind

        self.addCleanup(forget_fake_module)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

        self.errors = []
        self.module.messagebox.showerror = lambda title, message: self.errors.append(message)
        self.app = self.module.SafeShareApp()

    # ---- helpers -----------------------------------------------------------
    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def choose(self, path):
        self.module.filedialog.askopenfilename = lambda **kwargs: str(path)
        self.app.choose_file()

    def pump(self, done, timeout=5.0):
        """Behave like Tk's timer: poll until ``done()`` or time out."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.app._poll_results()
            if done():
                return
            time.sleep(0.005)
        self.fail("the window did not finish the operation in time")

    def buttons(self):
        return self.app.inspect_button.options["state"], self.app.clean_button.options["state"]

    def dirty_jpeg(self):
        return insert_after_soi(
            fixture("rgb_baseline.jpg"), segment(0xE1, helpers.rich_exif()), segment(0xFE, b"private")
        ) + b"TRAILER"

    # ---- tests ---------------------------------------------------------------
    def test_window_builds_and_starts_polling(self):
        self.assertIn("Welcome to SafeShare", self.app.report.body)
        self.assertEqual(self.buttons(), ("disabled", "disabled"))
        self.assertTrue(any(ms == 100 and cb == self.app._poll_results for ms, cb in self.app.scheduled))

    def test_choose_then_inspect_shows_the_report(self):
        self.choose(self.write("photo.jpg", self.dirty_jpeg()))
        self.assertEqual(self.app.file_label.text, "photo.jpg")
        self.assertEqual(self.buttons(), ("normal", "normal"))

        self.app.inspect_selected()
        self.assertEqual(self.buttons(), ("disabled", "disabled"))  # busy while working
        self.pump(lambda: "GPS location" in self.app.report.body)
        self.assertEqual(self.app.status.text, "Inspection complete")
        self.assertEqual(self.buttons(), ("normal", "normal"))
        self.assertIsNotNone(self.app.last_inspection)
        self.assertEqual(self.errors, [])

    def test_sanitize_writes_a_verified_copy_in_the_chosen_mode(self):
        source = self.write("photo.jpg", self.dirty_jpeg())
        self.choose(source)
        target = self.root / "photo_clean.jpg"
        self.module.filedialog.asksaveasfilename = lambda **kwargs: str(target)

        self.app.mode_button.set(self.module.MODE_LABELS[self.module.PrivacyMode.MAXIMUM])
        self.app._mode_changed(self.app.mode_button.get())
        self.assertIn("Removes everything", self.app.mode_help.text)
        self.app.strip_trailing.select()

        self.app.sanitize_selected()
        self.pump(lambda: "Sanitization and verification" in self.app.report.body)
        self.assertTrue(target.exists())
        self.assertIn("PASS", self.app.report.body)
        self.assertIn("Maximum privacy", self.app.report.body)
        self.assertIn("Sanitized copy saved: photo_clean.jpg", self.app.status.text)
        self.assertEqual(self.buttons(), ("normal", "normal"))
        self.assertEqual(source.read_bytes(), self.dirty_jpeg())  # the original is untouched

    def test_options_are_read_from_the_controls(self):
        self.app.mode_button.set(self.module.MODE_LABELS[self.module.PrivacyMode.BALANCED])
        self.app.strip_trailing.deselect()
        options = self.app._current_options()
        self.assertEqual(options.mode, self.module.PrivacyMode.BALANCED)
        self.assertFalse(options.strip_trailing_data)

    def test_a_bad_file_becomes_an_error_dialog_and_buttons_come_back(self):
        self.choose(self.write("fake.jpg", b"this is not a jpeg"))
        self.app.inspect_selected()
        self.pump(lambda: bool(self.errors))
        self.assertIn("JPEG SOI marker", self.errors[0])
        self.assertEqual(self.app.status.text, "Operation failed")
        self.assertEqual(self.buttons(), ("normal", "normal"))

    def test_existing_destination_is_refused_before_any_work_starts(self):
        self.choose(self.write("photo.jpg", self.dirty_jpeg()))
        existing = self.write("taken.jpg", b"keep me")
        self.module.filedialog.asksaveasfilename = lambda **kwargs: str(existing)
        self.app.sanitize_selected()
        self.assertEqual(self.errors and "will not overwrite" in self.errors[0], True)
        self.assertEqual(existing.read_bytes(), b"keep me")
        self.assertEqual(self.buttons(), ("normal", "normal"))  # never went busy

    def test_cancelled_dialogs_do_nothing(self):
        self.module.filedialog.askopenfilename = lambda **kwargs: ""
        self.app.choose_file()
        self.assertIsNone(self.app.selected_path)
        self.choose(self.write("photo.jpg", self.dirty_jpeg()))
        self.module.filedialog.asksaveasfilename = lambda **kwargs: ""
        self.app.sanitize_selected()
        self.assertEqual(self.buttons(), ("normal", "normal"))

    # ---- FIX 7: the polling loop must survive failures ---------------------------
    def test_a_crashing_result_handler_is_reported_and_the_window_keeps_working(self):
        self.choose(self.write("photo.jpg", self.dirty_jpeg()))
        real_set_report = self.app._set_report
        calls = {"n": 0}

        def flaky(text):
            calls["n"] += 1
            if calls["n"] == 1:  # only the first result display fails
                raise RuntimeError("widget destroyed")
            real_set_report(text)

        self.app._set_report = flaky
        self.app.inspect_selected()
        before = len(self.app.scheduled)
        self.pump(lambda: bool(self.errors))
        self.assertIn("Unexpected error while showing the result", self.errors[0])
        self.assertGreater(len(self.app.scheduled), before)        # the timer was re-armed
        self.assertEqual(self.buttons(), ("normal", "normal"))      # not stuck "busy"

        # ...and the window keeps working afterwards.
        self.app.inspect_selected()
        self.pump(lambda: "GPS location" in self.app.report.body)

    def test_polling_is_rearmed_even_if_the_error_dialog_itself_fails(self):
        # This is the case that really needs the ``finally`` in _poll_results:
        # the exception escapes drain() (the dialog is what broke), so only the
        # ``finally`` keeps the timer alive. Measure that exact call, not just
        # "some poll re-armed", which happens on every earlier, uneventful tick.
        dialog_calls = []

        def broken_dialog(title, message):
            dialog_calls.append(message)
            raise RuntimeError("no display")

        self.module.messagebox.showerror = broken_dialog
        self.choose(self.write("fake.jpg", b"not a jpeg"))
        self.app.inspect_selected()
        deadline = time.time() + 5
        while time.time() < deadline:
            scheduled_before = len(self.app.scheduled)
            try:
                self.app._poll_results()
            except RuntimeError:
                self.assertEqual(len(dialog_calls), 1)
                self.assertGreater(len(self.app.scheduled), scheduled_before)  # re-armed despite the crash
                return
            time.sleep(0.005)
        self.fail("the error dialog was never reached")


if __name__ == "__main__":
    unittest.main()
