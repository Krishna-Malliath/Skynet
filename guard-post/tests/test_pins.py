"""Content-hash pins on the vendored files. Editing either file fails this test on purpose:
re-sync with cloud-brain, get tests/test_crosscheck.py green (REQUIRE_CROSSCHECK=1), then update
the hash below in the same change."""

import hashlib
from pathlib import Path

PINS = {
    "rules_check.py": "d1df8a48a9ac1af6842decc2db4a59289ce1f49407cd02ee36815217abbf2484",
    "verify.py": "677856a36f84bb25fcf8f75fd85448a067a6397dc86d1376b741493911f9109b",
}


def digest(name: str) -> str:
    raw = (Path(__file__).parents[1] / "guard_post" / name).read_bytes()
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def test_vendored_files_match_their_pins() -> None:
    for name, pin in PINS.items():
        assert digest(name) == pin, f"{name} changed: re-vendor, cross-check, update the pin"
