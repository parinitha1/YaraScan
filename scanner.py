"""
scanner.py - Core YARA scanning logic

This module handles:
1. Loading YARA rules from a directory
2. Scanning individual files
3. Scanning entire directories
4. Returning structured match results
"""

import yara
import os
import hashlib
import time
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional


# ---------------------------------------------------------------------------
# Data classes — these are just clean containers for our results
# ---------------------------------------------------------------------------

@dataclass
class StringMatch:
    """Represents a single matched string within a file."""
    identifier: str        # e.g. "$s1"
    offset: int            # byte offset in the file where the match was found
    data: str              # the actual matched content (decoded for display)


@dataclass
class RuleMatch:
    """Represents a YARA rule that matched a file."""
    rule_name: str
    namespace: str
    tags: list
    meta: dict
    matched_strings: list[StringMatch]


@dataclass
class FileScanResult:
    """Full scan result for a single file."""
    filepath: str
    filename: str
    filesize: int
    md5: str
    sha256: str
    scan_time_ms: float
    matches: list[RuleMatch] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def is_clean(self):
        return len(self.matches) == 0

    @property
    def severity(self):
        """Highest severity across all matched rules."""
        severities = []
        for match in self.matches:
            s = match.meta.get("severity", "unknown").lower()
            severities.append(s)
        # Priority order
        for level in ["high", "medium", "low", "info"]:
            if level in severities:
                return level
        return "unknown" if severities else "clean"


# ---------------------------------------------------------------------------
# Rule loading
# ---------------------------------------------------------------------------

def load_rules(rules_dir: str) -> yara.Rules:
    """
    Load all .yar and .yara files from a directory into a compiled YARA ruleset.

    YARA rules must be compiled before use. yara.compile() can take:
    - a single file path (filepath=)
    - a dict of {namespace: filepath} for multiple files (filepaths=)
    """
    rules_path = Path(rules_dir)
    rule_files = {}

    for ext in ("*.yar", "*.yara"):
        for rule_file in rules_path.glob(ext):
            # namespace = filename without extension, used to group rules
            namespace = rule_file.stem
            rule_files[namespace] = str(rule_file)

    if not rule_files:
        raise FileNotFoundError(f"No .yar or .yara files found in: {rules_dir}")

    print(f"[*] Loaded {len(rule_files)} rule file(s): {list(rule_files.keys())}")

    # Compile all rules at once — this is efficient, do it once before scanning
    compiled = yara.compile(filepaths=rule_files)
    return compiled


# ---------------------------------------------------------------------------
# File hashing
# ---------------------------------------------------------------------------

def hash_file(filepath: str) -> tuple[str, str]:
    """Return (md5, sha256) hex digests for a file."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:
        # Read in chunks to handle large files without loading all into memory
        for chunk in iter(lambda: f.read(8192), b""):
            md5.update(chunk)
            sha256.update(chunk)

    return md5.hexdigest(), sha256.hexdigest()


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def scan_file(filepath: str, compiled_rules: yara.Rules) -> FileScanResult:
    """
    Scan a single file against compiled YARA rules.

    Returns a FileScanResult with all match details.
    """
    path = Path(filepath)
    start = time.time()

    try:
        filesize = path.stat().st_size
        md5, sha256 = hash_file(filepath)

        # This is the core YARA call — match() returns a list of Match objects
        # timeout=60 prevents hanging on huge files
        raw_matches = compiled_rules.match(filepath, timeout=60)

        elapsed_ms = (time.time() - start) * 1000

        # Convert raw YARA match objects into our clean dataclasses
        rule_matches = []
        for m in raw_matches:
            strings = []
            for s in m.strings:
                # s is a StringMatch namedtuple: (offset, identifier, data)
                strings.append(StringMatch(
                    identifier=s.identifier,
                    offset=s.instances[0].offset if s.instances else 0,
                    data=repr(s.instances[0].matched_data[:80]) if s.instances else ""
                ))

            rule_matches.append(RuleMatch(
                rule_name=m.rule,
                namespace=m.namespace,
                tags=list(m.tags),
                meta=dict(m.meta),
                matched_strings=strings
            ))

        return FileScanResult(
            filepath=str(path.resolve()),
            filename=path.name,
            filesize=filesize,
            md5=md5,
            sha256=sha256,
            scan_time_ms=round(elapsed_ms, 2),
            matches=rule_matches
        )

    except yara.TimeoutError:
        return FileScanResult(
            filepath=str(path),
            filename=path.name,
            filesize=0, md5="", sha256="",
            scan_time_ms=0,
            error="Scan timed out (file too large or complex)"
        )
    except Exception as e:
        return FileScanResult(
            filepath=str(path),
            filename=path.name,
            filesize=0, md5="", sha256="",
            scan_time_ms=0,
            error=str(e)
        )


def scan_directory(directory: str, compiled_rules: yara.Rules,
                   recursive: bool = True) -> list[FileScanResult]:
    """
    Scan all files in a directory.

    Args:
        directory:      Path to scan
        compiled_rules: Pre-compiled YARA rules
        recursive:      If True, scan subdirectories too

    Returns:
        List of FileScanResult, one per file
    """
    results = []
    dir_path = Path(directory)

    pattern = "**/*" if recursive else "*"
    files = [f for f in dir_path.glob(pattern) if f.is_file()]

    print(f"[*] Scanning {len(files)} file(s) in: {directory}")

    for i, filepath in enumerate(files, 1):
        print(f"    [{i}/{len(files)}] {filepath.name}", end="\r")
        result = scan_file(str(filepath), compiled_rules)
        results.append(result)

    print()  # newline after progress
    return results
