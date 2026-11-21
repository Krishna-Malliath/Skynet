"""Shared sanitizer for UNTRUSTED text (sensor events, threat feeds)."""

import re
import unicodedata
from typing import Any

# C0/C1 controls, NUL, lone surrogates, soft hyphen, zero-width (200B-200F, 2060-2064), line/
# paragraph separators and bidi (2028-202E, 2066-2069), BOM, variation selectors (FE00-FE0F) and
# the invisible "tag" block (E0000-E007F, used to smuggle hidden text).
CTRL = re.compile(
    "[\x00-\x1f\x7f-\x9f\ud800-\udfff­​-‏ -‮⁠-⁤"
    "⁦-⁩﻿︀-️\U000e0000-\U000e007f]"
)


def clean(v: Any) -> Any:
    # NFKC first so look-alike forms (fullwidth, compatibility) cannot dodge the strip below
    return CTRL.sub("", unicodedata.normalize("NFKC", v)) if isinstance(v, str) else v
