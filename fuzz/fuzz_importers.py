#!/usr/bin/env python3
"""Atheris coverage-guided fuzz target for VPW offline input importers."""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET

import atheris
from app.importers import ImporterError, build_importer_registry

_REGISTRY = build_importer_registry()
_INPUT_TYPES = _REGISTRY.list_input_types()


def TestOneInput(data: bytes) -> None:
    """Fuzz all registered offline importers with arbitrary byte payloads."""
    if not data:
        return
    input_type = _INPUT_TYPES[data[0] % len(_INPUT_TYPES)]
    payload = data[1:]
    try:
        _REGISTRY.parse(input_type, payload, filename="fuzz-input.dat")
    except (
        ImporterError,
        ValueError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ET.ParseError,
    ):
        # Expected typed parse/validation failure for arbitrary malformed fuzz input.
        return


def main() -> None:
    """Run the Atheris fuzz target."""
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
