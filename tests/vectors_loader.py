"""Self-contained test vectors loader for pqblocks-policy."""

import json
from pathlib import Path

VECTORS_DIR = Path(__file__).parent / "vectors"


def load(name: str):
    """Load official test vector by name."""
    if name.endswith(".json"):
        name = name[:-5]

    target = VECTORS_DIR / "wycheproof" / f"{name}.json"
    if not target.exists():
        target = VECTORS_DIR / f"{name}.json"

    if target.exists():
        with open(target, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data.get("testGroups", data)

    return []
