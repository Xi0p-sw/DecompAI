"""Entropy measurements shared by static and entropy-aware deep analysis."""
import math
from collections import Counter

from .pe import mapped_section, mapped_size

HIGH_ENTROPY_THRESHOLD = 7.2
HIGH_ENTROPY_MIN_BYTES = 4096
HIGH_ENTROPY_WINDOW = 1024
HIGH_ENTROPY_ENTRY_WINDOW = 1024
MAX_OPAQUE_RANGES = 256


def entropy(data):
    if not data:
        return 0.0
    return round(-sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values()), 4)


def high_entropy_ranges(code, window=HIGH_ENTROPY_WINDOW, threshold=HIGH_ENTROPY_THRESHOLD):
    """Return merged [start, end) offsets of opaque windows in a byte sequence."""
    ranges = []
    start = end = None
    for pos in range(0, len(code) - window + 1, window):
        if entropy(code[pos:pos + window]) >= threshold:
            if start is None:
                start = pos
            end = pos + window
        elif start is not None:
            ranges.append((start, end))
            start = end = None
    if start is not None:
        ranges.append((start, end))
    return ranges


def is_high_entropy_section(section):
    return (section.get("entropy") is not None
            and section.get("raw_size", 0) >= HIGH_ENTROPY_MIN_BYTES
            and section["entropy"] >= HIGH_ENTROPY_THRESHOLD)


def executable_sections(report):
    pe_info = report.get("pe") or {}
    properties = (report.get("properties") or {}).get("pe") or {}
    properties_sections = properties.get("sections") or []
    sections = (properties_sections if any(section.get("entropy") is not None for section in properties_sections)
                else pe_info.get("sections") or [])
    return [section for section in sections
            if section.get("raw_size", 0) > 0 and "X" in (section.get("rights") or "")]


def high_entropy_sections(report):
    return [section for section in executable_sections(report)
            if is_high_entropy_section(section)]


def _local_entry_entropy(sample, section, entry_rva, size=HIGH_ENTROPY_ENTRY_WINDOW):
    if sample is None:
        return None
    delta = entry_rva - section.get("rva", 0)
    available = mapped_size(section) - delta
    if delta < 0 or available <= 0:
        return None
    length = min(size, available)
    try:
        with open(sample, "rb") as stream:
            stream.seek(section["offset"] + delta)
            raw = stream.read(length)
    except (OSError, KeyError, TypeError):
        return None
    return entropy(raw) if len(raw) >= 64 else None


def _clip_out(ranges, start, end):
    result = []
    for left, right in ranges:
        if right <= start or left >= end:
            result.append((left, right))
            continue
        if left < start:
            result.append((left, start))
        if right > end:
            result.append((end, right))
    return result


def _section_ranges(sample, section, entry_rva, protect_entry):
    size = mapped_size(section)
    if size < HIGH_ENTROPY_WINDOW:
        return []
    data = None
    if sample is not None:
        try:
            with open(sample, "rb") as stream:
                stream.seek(section["offset"])
                data = stream.read(size)
        except (OSError, KeyError, TypeError):
            data = None
    if data is None or len(data) < HIGH_ENTROPY_WINDOW:
        ranges = [(0, size)]
    else:
        ranges = high_entropy_ranges(data)
    if protect_entry:
        delta = entry_rva - section.get("rva", 0)
        if 0 <= delta < size:
            ranges = _clip_out(ranges, delta, min(size, delta + HIGH_ENTROPY_ENTRY_WINDOW))
    return ranges


def _merge_ranges(ranges):
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def analysis_profile(report, sample=None):
    """Describe executable entropy and whether Ghidra should be skipped or bounded.

    High entropy is a hypothesis: packed or encrypted data can still contain a
    small readable stub. Therefore only a uniformly opaque image is skipped;
    mixed images keep low-entropy code and exclude high-entropy blocks.
    """
    sections = executable_sections(report)
    high = [section for section in sections if is_high_entropy_section(section)]
    executable_bytes = sum(max(0, section.get("raw_size", 0)) for section in sections)
    high_bytes = sum(max(0, section.get("raw_size", 0)) for section in high)
    info = report.get("pe") or {}
    entry_rva = info.get("entry_rva")
    entry_section = None
    if isinstance(entry_rva, int):
        entry_section = mapped_section(entry_rva, sections)
    entry_entropy = None
    if entry_section is not None:
        local = _local_entry_entropy(sample, entry_section, entry_rva)
        entry_entropy = local if local is not None else entry_section.get("entropy")
    entry_high = bool(entry_section is not None and is_high_entropy_section(entry_section)
                      and (entry_entropy is None or entry_entropy >= HIGH_ENTROPY_THRESHOLD))
    low_bytes = executable_bytes - high_bytes
    skip_ghidra = bool(sections and entry_high and high_bytes and low_bytes < HIGH_ENTROPY_MIN_BYTES)
    protected_entry = bool(entry_section is not None and is_high_entropy_section(entry_section)
                           and not entry_high)
    ranges = []
    for section in high:
        base = section.get("rva", 0)
        for start, end in _section_ranges(sample, section, entry_rva, protected_entry):
            ranges.append((base + start, base + end))
    ranges = _merge_ranges(ranges)[:MAX_OPAQUE_RANGES]
    return dict(
        threshold=HIGH_ENTROPY_THRESHOLD,
        min_section_bytes=HIGH_ENTROPY_MIN_BYTES,
        detected=bool(high),
        high_entropy_sections=[dict(name=section.get("name", ""), rva=section.get("rva", 0),
                                    size=section.get("raw_size", 0), entropy=section.get("entropy"))
                               for section in high[:32]],
        high_entropy_bytes=high_bytes,
        executable_bytes=executable_bytes,
        high_entropy_ratio=round(high_bytes / executable_bytes, 4) if executable_bytes else 0.0,
        opaque_ranges=[dict(rva=start, size=end - start) for start, end in ranges],
        entry_rva=entry_rva,
        entry_section=entry_section.get("name") if entry_section else None,
        entry_entropy=entry_entropy,
        entry_in_high_entropy=entry_high,
        skip_ghidra=skip_ghidra,
    )
