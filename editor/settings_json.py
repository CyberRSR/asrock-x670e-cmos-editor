from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from model import Document, Item

FORMAT_NAME = "asrock-cmos-settings"
FORMAT_VERSION = 1


@dataclass
class ImportReport:
    total: int = 0
    applied: int = 0
    unchanged: int = 0
    skipped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.applied > 0

    def text(self) -> str:
        lines = [f"Entries: {self.total}", f"Applied: {self.applied}", f"Unchanged: {self.unchanged}",
                 f"Skipped: {len(self.skipped)}", f"Errors: {len(self.errors)}"]
        if self.skipped:
            lines += ["", "SKIPPED", *self.skipped]
        if self.errors:
            lines += ["", "ERRORS", *self.errors]
        return "\n".join(lines)


def item_id(item: Item) -> str:
    return f"{item.varstore}+0x{item.offset:x}/{item.size}"


def entry_id(item: Item) -> str:
    question = f"{item.qid:#05x}" if item.qid is not None else "none"
    return f"{item_id(item)}/{question}"


def export_settings(document: Document, path: Path) -> None:
    entries = []
    for item in document.items:
        entries.append({
            "entry_id": entry_id(item),
            "id": item_id(item),
            "path": list(item.path),
            "value": document.value_text(item),
            "factory_default": document.default_text(item),
            "type": item.kind,
            "options": [document.option_label(item, option) for option in document.options_for(item)],
        })
    payload = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "settings": entries,
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def import_settings(document: Document, path: Path) -> ImportReport:
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("format") != FORMAT_NAME:
        raise ValueError(f"JSON format must be {FORMAT_NAME!r}")
    if payload.get("version") != FORMAT_VERSION:
        raise ValueError(f"unsupported JSON version: {payload.get('version')!r}")
    entries = payload.get("settings")
    if not isinstance(entries, list):
        raise ValueError("JSON field 'settings' must be an array")

    by_entry_id = {}
    for item in document.items:
        by_entry_id.setdefault(entry_id(item), []).append(item)
    report = ImportReport(total=len(entries))
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for index, entry in enumerate(entries, 1):
        prefix = f"#{index}"
        if not isinstance(entry, dict):
            report.skipped.append(f"{prefix}: entry is not an object")
            continue
        raw_path = entry.get("path")
        if isinstance(raw_path, str):
            path_parts = tuple(part.strip() for part in raw_path.split(">") if part.strip())
        elif isinstance(raw_path, list) and all(isinstance(part, str) for part in raw_path):
            path_parts = tuple(raw_path)
        else:
            path_parts = ()
        name = " > ".join(path_parts) or prefix
        key = entry.get("entry_id")
        if not isinstance(key, str) or not key:
            report.skipped.append(f"{name}: missing entry_id; setting was not changed")
            continue
        candidates = by_entry_id.get(key, [])
        if not candidates:
            report.skipped.append(f"{name}: setting entry_id {key!r} is missing")
            continue
        matches = [item for item in candidates if item.path == path_parts]
        if not matches:
            report.skipped.append(f"{name}: setting was renamed or its path changed")
            continue
        item = matches[0]
        if key in seen:
            report.skipped.append(f"{name}: duplicate entry_id {key!r}")
            continue
        seen.add(key)
        if "value" not in entry:
            report.errors.append(f"{name}: missing value")
            continue
        value = entry["value"]
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            report.errors.append(f"{name}: value must be a string or number")
            continue
        value_text = str(value)
        if document.value_text(item) == value_text:
            report.unchanged += 1
            continue
        try:
            document.set_value_text(item, value_text)
        except (ValueError, TypeError, OverflowError) as exc:
            report.errors.append(f"{name}: {exc}")
        else:
            report.applied += 1
    return report
