# Changelog

## 0.2.1

Bug-fix release. Every change in the code is tagged `[0.2.1 · FIX n]`
(`grep -rn "0.2.1" src tests`), with the reasoning next to it.

### Fixed
1. **`--keep-trailing-data` failed with real trailers.** The raw signature scan
   covered the whole output, so a kept Motion Photo video or MPF secondary image
   (which legitimately contain EXIF/XMP) always failed verification. The scan now
   skips what SafeShare deliberately keeps, and the kept trailer is instead
   compared byte for byte with the source.
2. **False alarm with some ICC profiles.** A kept profile whose own text mentions
   `http://ns.adobe.com` was reported as leaked XMP and the photo was refused.
3. **Verification did not cover what is kept.** The image digest ignores the Adobe
   colour-transform byte and the ICC profile, so altering the byte still gave a
   PASS. A colour digest, computed on source and output, is now required to match
   and is shown in the report.
4. **Hostile files could exhaust memory.** 19 MB of tiny segments took 14 s and
   about 1 GB. Files with more than 10,000 segments are now rejected immediately
   (the same file: 0.04 s, 56 MB).
5. **The copy could be more open than the original.** A `0600` original produced
   a `0644` copy. The copy now inherits the read/write bits (no execute, no
   setuid/setgid/sticky) and the umask can only tighten it.
6. **Zero padding after the image was reported as a risk.** It is now recognised
   as harmless. When real embedded data is removed, the report says it may have
   been an HDR gain map, a depth map or a Motion Photo clip.
7. **Fragile UI polling loop.** A crashing result handler stopped polling for good
   and left the window "busy". The thread logic moved to `ui/worker.py` (no GUI
   imports), handlers are guarded, and the timer is re-armed in a `finally`.

### Tests
- 65 -> 95 tests. New: a headless smoke test that loads the real window with fake
  `customtkinter`/`tkinter` modules and drives every button handler against the
  real code; tests for the background runner; permission, segment-limit, colour
  and trailer cases. Each fix was checked by mutation (undoing it makes a test fail).

### Repository
- Stopped tracking five compiled `.pyc` files that the 0.2.0 `.gitignore` could
  not untrack.

### Known limits
- The window has never been opened on a real display by the author of these fixes:
  the smoke test covers wiring, not appearance. Open it by hand once per release.

## 0.2.0

### Parser and sanitizer
- **Data after the EOI marker is handled instead of rejected.** Motion Photos, MPF
  secondary images and vendor trailers are detected, classified, reported and (by
  default) removed. Keeping them is an explicit opt-in.
- **Allow-list sanitization.** The output is rebuilt from the segments needed to
  decode the picture (DQT, DHT, DAC, DRI, DNL, DHP, EXP, SOFn, SOS) plus the
  entropy-coded data. APPn, COM, reserved and unknown markers are dropped.
- **Two privacy modes.** *Balanced* (default) keeps the ICC colour profile and a
  rebuilt 32-byte EXIF block containing only the Orientation flag, so photos are
  not shown rotated. *Maximum* removes everything and says what that may cost.
- **Adobe APP14 colour-transform flag** is kept (rebuilt canonically, 12 bytes) for
  3- and 4-component images in both modes, because dropping it corrupts RGB/CMYK
  colours. Everything else in APP14 is discarded.
- **Richer inspection:** embedded EXIF thumbnail, XMP and extended XMP, MPF,
  IPTC/Photoshop, JFIF thumbnails, MakerNote, serial numbers, owner names, Windows
  XP* tags and UserComment text, plus a plain-language "privacy risks" summary.
- **Independent verification, run before anything is written:** image-data digest
  must be identical, no disallowed segment may remain, and a raw byte-signature scan
  (which does not rely on the parser) must be clean. SHA-256 of source and output
  and the image-data digest are shown.
- **Atomic, never-overwrite writes** through a temporary file in the destination
  folder, followed by a read-back hash check. Failures leave nothing behind.
- 256 MiB input size limit; bounded EXIF parsing.

### Application
- Privacy-level selector and "remove hidden data" option in the UI.
- Command-line interface: `safeshare inspect FILE`, `safeshare clean FILE`.
- **Bug fix:** error dialogs in the UI raised `NameError` (the `except ... as exc`
  variable was used by a callback after it had been deleted). Worker threads now
  post results through a queue polled by the Tk main loop.

### Repository
- `.gitignore`; removed committed `__pycache__` and `egg-info`.
- `src/main.py` is now a real entry point.
- `requires-python` relaxed from `==3.12.*` to `>=3.10`.
- Tests grew from 7 to 65: real JPEG fixtures, decoded-pixel comparisons (when
  Pillow is present), deterministic fuzzing, a "network is blocked" test, CLI and
  report tests. CI runs them on Windows, macOS and Linux for Python 3.10–3.13.

## 0.1.0
- First MVP scaffold: JPEG marker/EXIF inspection and APP/COM removal.
