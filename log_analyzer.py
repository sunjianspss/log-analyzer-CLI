#!/usr/bin/env python3
"""Production-oriented CLI for log structuring and lightweight analysis."""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, TextIO, Tuple


DEFAULT_ENCODINGS = ("utf-8", "utf-8-sig", "gb18030", "gbk")
DEFAULT_INCLUDE_PATTERNS = (".log", ".txt")
DEFAULT_TOP_N = 5
MAX_SAFE_INTEGER = 9_007_199_254_740_991
LARGE_OUTPUT_LINE_THRESHOLD = 1000

LEVEL_FIELD_CANDIDATES = ("level", "debuglevel", "severity")
TIME_FIELD_CANDIDATES = ("ts", "time", "timestamp", "datetime")
MESSAGE_FIELD_CANDIDATES = ("message", "msg", "message_text")
SPACE_FRIENDLY_FIELDS = set(TIME_FIELD_CANDIDATES) | set(MESSAGE_FIELD_CANDIDATES)
SAFE_SINGLE_COLON_KEYS = {
    "ts",
    "time",
    "timestamp",
    "datetime",
    "level",
    "debuglevel",
    "severity",
    "message",
    "msg",
}

FIELD_START_RE = re.compile(
    r"(?P<prefix>^|\$\$+|[\s|,;]+)(?P<key>[A-Za-z0-9_.-]+)\s*(?P<sep>[:=])\s*"
)
INTEGER_RE = re.compile(r"^[+-]?(?:0|[1-9]\d*)$")
LEADING_ZERO_INTEGER_RE = re.compile(r"^[+-]?0\d+$")
FLOAT_RE = re.compile(
    r"^[+-]?(?:"
    r"(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?"
    r"|"
    r"\d+[eE][+-]?\d+"
    r")$"
)
NUMERIC_TIMESTAMP_RE = re.compile(r"^\d{10}(?:\d{3})?$")
JAVA_STACK_FRAME_RE = re.compile(
    r"^\s*at\s+(?P<symbol>[A-Za-z0-9_.$<>]+)\((?P<location>[^)]*)\)\s*$"
)
JAVA_EXCEPTION_RE = re.compile(
    r"^(?P<exception>[A-Za-z_$][\w.$]*(?:Exception|Error|Throwable|SQLException))"
    r"(?::\s*(?P<message>.*))?$"
)
JAVA_CAUSED_BY_RE = re.compile(
    r"^Caused by:\s+(?P<exception>[A-Za-z_$][\w.$]*(?:Exception|Error|Throwable|SQLException))"
    r"(?::\s*(?P<message>.*))?$"
)
JAVA_OMITTED_RE = re.compile(r"^\.\.\.\s+(?P<count>\d+)\s+more$")
MESSAGE_BIZ_RE = re.compile(
    r"^(?P<event>[^:：]+)[:：]\s*(?P<code>[A-Za-z0-9][A-Za-z0-9_.-]*)(?P<name>[\u4e00-\u9fff].+)$"
)

EXIT_SUCCESS = 0
EXIT_ARGUMENT_ERROR = 2
EXIT_INPUT_ERROR = 3
EXIT_STRICT_FAILURE = 4


@dataclass
class RuntimeState:
    input_files: set[str] = field(default_factory=set)
    file_errors: int = 0
    decode_errors: int = 0
    parse_errors: int = 0
    warnings: int = 0


@dataclass
class OutputWriter:
    stream: TextIO
    format_name: str
    ensure_ascii: bool
    pretty: bool
    started: bool = False
    closed: bool = False


def is_empty_value(value: Any) -> bool:
    if value is None or value == "":
        return True
    if isinstance(value, (list, dict)) and not value:
        return True
    return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Convert line-oriented logs into structured JSON, optionally compute summary "
            "statistics, and keep undecidable content instead of guessing."
        )
    )
    parser.add_argument(
        "--input",
        help="Input path. File and directory are supported. If omitted, read from stdin.",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Recursively scan subdirectories when --input points to a directory.",
    )
    parser.add_argument(
        "--include",
        action="append",
        metavar="PATTERN",
        help=(
            "File extension or glob pattern for directory input. Repeatable and comma-aware. "
            "Default: .log, .txt"
        ),
    )
    parser.add_argument(
        "--encoding",
        help=(
            "Preferred input encoding. If omitted, try common encodings: "
            "utf-8, utf-8-sig, gb18030, gbk."
        ),
    )
    parser.add_argument(
        "--fail-on-decode-error",
        action="store_true",
        help="Fail immediately when a file cannot be decoded cleanly.",
    )
    parser.add_argument(
        "--output",
        help="Structured record output path. If omitted, write records to stdout.",
    )
    parser.add_argument(
        "--summary-output",
        help=(
            "Summary JSON output path. When omitted and --stats is used with --output, "
            "a sibling *.summary.json file is created automatically."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("json-array", "ndjson"),
        default="ndjson",
        help="Output format for record mode. Default: ndjson, recommended for large logs.",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON. Supported for json-array output and summary-only output.",
    )
    parser.add_argument(
        "--ensure-ascii",
        action="store_true",
        help="Escape non-ASCII characters in JSON output.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting an existing output file.",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Emit a summary JSON report in addition to structured records.",
    )
    parser.add_argument(
        "--top",
        type=int,
        metavar="N",
        help="Include top N high-frequency message/event entries in the summary.",
    )
    parser.add_argument(
        "--level-field",
        help="Level field name override. Default auto-detects level/debuglevel/severity.",
    )
    parser.add_argument(
        "--time-field",
        help="Time field name override. Default auto-detects ts/time/timestamp/datetime.",
    )
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="Only output the summary JSON and skip per-line structured records.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Stop on file read, decode, or line parsing errors.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print additional processing details to stderr.",
    )
    parser.add_argument(
        "--keep-duplicate-keys",
        action="store_true",
        help="Preserve overwritten duplicate field values in duplicate_keys.",
    )
    parser.add_argument(
        "--omit-raw",
        action="store_true",
        help="Omit the raw source line from structured record output.",
    )
    parser.add_argument(
        "--omit-empty-fields",
        action="store_true",
        help="Omit fields whose values are empty strings, null, empty arrays, or empty objects.",
    )
    return parser


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.pretty and not (args.summary_only or args.format == "json-array"):
        parser.error("--pretty is only supported with --format json-array or --summary-only.")
    if args.top is not None and args.top <= 0:
        parser.error("--top must be a positive integer.")

    if args.input:
        input_path = Path(args.input)
        if not input_path.exists():
            parser.error(f"input path does not exist: {args.input}")
        args.input_path = input_path
    else:
        args.input_path = None

    if args.output:
        output_path = Path(args.output)
        if output_path.parent and not output_path.parent.exists():
            parser.error(f"output directory does not exist: {output_path.parent}")
        args.output_path = output_path
    else:
        args.output_path = None

    if args.summary_output:
        summary_output_path = Path(args.summary_output)
        if summary_output_path.parent and not summary_output_path.parent.exists():
            parser.error(f"summary output directory does not exist: {summary_output_path.parent}")
        args.summary_output_path = summary_output_path
    else:
        args.summary_output_path = None

    if args.input_path is not None and args.output_path is not None:
        if args.input_path.is_file() and is_same_path(args.input_path, args.output_path):
            parser.error("--output must not point to the same file as --input")
        if args.input_path.is_dir() and is_path_within(args.output_path, args.input_path):
            parser.error("--output must not be placed inside the input directory")
        if args.output_path.exists() and not args.overwrite:
            parser.error(f"output path already exists: {args.output}; use --overwrite to replace it")

    if args.input_path is not None and args.summary_output_path is not None:
        if args.input_path.is_file() and is_same_path(args.input_path, args.summary_output_path):
            parser.error("--summary-output must not point to the same file as --input")
        if args.input_path.is_dir() and is_path_within(args.summary_output_path, args.input_path):
            parser.error("--summary-output must not be placed inside the input directory")
        if args.summary_output_path.exists() and not args.overwrite:
            parser.error(
                f"summary output path already exists: {args.summary_output}; use --overwrite to replace it"
            )

    args.summary_requested = args.stats or args.summary_only or args.top is not None

    if args.summary_output_path is not None and not args.summary_requested:
        parser.error("--summary-output requires --stats, --top, or --summary-only")

    if args.summary_only and args.output_path is not None and args.summary_output_path is not None:
        parser.error("use either --output or --summary-output with --summary-only, not both")

    if args.summary_only:
        args.records_output_path = None
        args.effective_summary_output_path = args.summary_output_path or args.output_path
    else:
        args.records_output_path = args.output_path
        if args.summary_output_path is not None:
            args.effective_summary_output_path = args.summary_output_path
        elif args.summary_requested and args.output_path is not None:
            args.effective_summary_output_path = derive_summary_output_path(args.output_path)
        else:
            args.effective_summary_output_path = None

    if (
        args.records_output_path is not None
        and args.effective_summary_output_path is not None
        and is_same_path(args.records_output_path, args.effective_summary_output_path)
    ):
        parser.error("record output and summary output must not point to the same file")

    if (
        args.effective_summary_output_path is not None
        and args.summary_output_path is None
        and args.effective_summary_output_path.exists()
        and not args.overwrite
    ):
        parser.error(
            "derived summary output path already exists; use --overwrite or specify --summary-output"
        )

    args.include_patterns = normalize_include_patterns(args.include)
    args.top_n = args.top if args.top is not None else DEFAULT_TOP_N
    return args


def normalize_include_patterns(values: Optional[Sequence[str]]) -> List[str]:
    if not values:
        return list(DEFAULT_INCLUDE_PATTERNS)

    patterns: List[str] = []
    for item in values:
        for part in item.split(","):
            value = part.strip()
            if value:
                patterns.append(value)
    return patterns or list(DEFAULT_INCLUDE_PATTERNS)


def derive_summary_output_path(output_path: Path) -> Path:
    if output_path.suffix:
        return output_path.with_name(f"{output_path.stem}.summary.json")
    return output_path.with_name(f"{output_path.name}.summary.json")


def log_error(message: str, stderr: TextIO = sys.stderr) -> None:
    print(f"ERROR: {message}", file=stderr)


def log_warning(message: str, state: RuntimeState, stderr: TextIO = sys.stderr) -> None:
    state.warnings += 1
    print(f"WARNING: {message}", file=stderr)


def log_verbose(message: str, verbose: bool, stderr: TextIO = sys.stderr) -> None:
    if verbose:
        print(f"INFO: {message}", file=stderr)


def is_glob_pattern(pattern: str) -> bool:
    return any(char in pattern for char in "*?[]")


def canonical_path(path: Path) -> Path:
    return path.expanduser().resolve()


def is_same_path(left: Path, right: Path) -> bool:
    return canonical_path(left) == canonical_path(right)


def is_path_within(child: Path, parent: Path) -> bool:
    try:
        canonical_path(child).relative_to(canonical_path(parent))
        return True
    except ValueError:
        return False


def matches_include(path: Path, patterns: Sequence[str]) -> bool:
    if not patterns:
        return True

    file_name = path.name.lower()
    full_path = path.as_posix().lower()
    suffix = path.suffix.lower()

    for pattern in patterns:
        lowered = pattern.lower()
        if is_glob_pattern(lowered):
            if fnmatch.fnmatch(file_name, lowered) or fnmatch.fnmatch(full_path, lowered):
                return True
            continue

        normalized_extension = lowered if lowered.startswith(".") else f".{lowered}"
        if suffix == normalized_extension:
            return True

    return False


def iter_input_files(
    input_path: Path,
    recursive: bool,
    include_patterns: Sequence[str],
    excluded_path: Optional[Path] = None,
) -> Iterator[Path]:
    if input_path.is_file():
        if excluded_path is None or not is_same_path(input_path, excluded_path):
            yield input_path
        return

    iterator = input_path.rglob("*") if recursive else input_path.iterdir()
    for candidate in sorted(iterator):
        if excluded_path is not None and is_same_path(candidate, excluded_path):
            continue
        if candidate.is_file() and matches_include(candidate, include_patterns):
            yield candidate


def encoding_candidates(preferred_encoding: Optional[str]) -> List[str]:
    if preferred_encoding:
        return [preferred_encoding]
    return list(DEFAULT_ENCODINGS)


def iter_file_lines(
    path: Path,
    preferred_encoding: Optional[str],
    fail_on_decode_error: bool,
    strict: bool,
    state: RuntimeState,
    verbose: bool,
    stderr: TextIO = sys.stderr,
) -> Iterator[Tuple[str, int, str]]:
    candidates = encoding_candidates(preferred_encoding)
    last_decode_error: Optional[UnicodeDecodeError] = None

    for encoding in candidates:
        try:
            log_verbose(f"reading {path} with encoding={encoding}", verbose, stderr)
            with path.open("r", encoding=encoding, errors="strict") as handle:
                state.input_files.add(str(path))
                for line_number, line in enumerate(handle, 1):
                    yield str(path), line_number, line.rstrip("\r\n")
                return
        except UnicodeDecodeError as exc:
            last_decode_error = exc
            continue
        except OSError as exc:
            state.file_errors += 1
            message = f"cannot read file {path}: {exc}"
            if strict:
                raise RuntimeError(message) from exc
            log_warning(message, state, stderr)
            return

    state.decode_errors += 1
    message = (
        f"decode failed for {path} using encodings {', '.join(candidates)}"
        if last_decode_error is None
        else f"decode failed for {path}: {last_decode_error}"
    )
    if fail_on_decode_error or strict:
        raise RuntimeError(message)

    fallback_encoding = preferred_encoding or "gb18030"
    log_warning(f"{message}; falling back to {fallback_encoding} with replacement", state, stderr)

    try:
        with path.open("r", encoding=fallback_encoding, errors="replace") as handle:
            state.input_files.add(str(path))
            for line_number, line in enumerate(handle, 1):
                yield str(path), line_number, line.rstrip("\r\n")
    except OSError as exc:
        state.file_errors += 1
        fallback_message = f"cannot read file {path} during replacement fallback: {exc}"
        if strict:
            raise RuntimeError(fallback_message) from exc
        log_warning(fallback_message, state, stderr)


def iter_input_lines(
    input_path: Optional[Path],
    recursive: bool,
    include_patterns: Sequence[str],
    encoding: Optional[str],
    fail_on_decode_error: bool,
    strict: bool,
    verbose: bool,
    state: RuntimeState,
    excluded_path: Optional[Path] = None,
    stdin: TextIO = sys.stdin,
    stderr: TextIO = sys.stderr,
) -> Iterator[Tuple[Optional[str], int, str]]:
    if input_path is None:
        log_verbose("reading from stdin", verbose, stderr)
        for line_number, line in enumerate(stdin, 1):
            yield None, line_number, line.rstrip("\r\n")
        return

    for path in iter_input_files(
        input_path,
        recursive,
        include_patterns,
        excluded_path=excluded_path,
    ):
        yield from iter_file_lines(
            path=path,
            preferred_encoding=encoding,
            fail_on_decode_error=fail_on_decode_error,
            strict=strict,
            state=state,
            verbose=verbose,
            stderr=stderr,
        )


def looks_like_complete_json(value: str) -> bool:
    text = value.strip()
    return bool(text) and text[0] in "{["


def parse_json_message(value: str) -> Any:
    text = value.strip()
    if not looks_like_complete_json(text):
        return value
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return value


def strip_matching_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def split_ambiguous_value(key: str, value: str, next_prefix: str) -> Tuple[str, Optional[str]]:
    cleaned = value.strip()
    if not cleaned:
        return "", None

    if next_prefix != " ":
        return cleaned, None

    lower_key = key.lower()
    if lower_key in SPACE_FRIENDLY_FIELDS:
        return cleaned, None

    if cleaned[0] in {'"', "'", "{", "["}:
        return cleaned, None

    pieces = cleaned.split(None, 1)
    if len(pieces) == 2:
        return pieces[0], pieces[1]
    return cleaned, None


def parse_special_line(raw: str, stripped: str) -> Optional[Dict[str, Any]]:
    if stripped == "":
        return {
            "raw": raw,
            "fields": {"line_type": "blank"},
            "status": "parsed",
        }

    match = JAVA_STACK_FRAME_RE.match(stripped)
    if match:
        symbol = match.group("symbol")
        location = match.group("location")
        stack_class, _, stack_method = symbol.rpartition(".")
        frame_fields: Dict[str, Any] = {
            "line_type": "stack_frame",
            "stack_symbol": symbol,
            "stack_class": stack_class or None,
            "stack_method": stack_method or symbol,
            "stack_location": location,
        }
        if ":" in location:
            stack_file, _, stack_line = location.rpartition(":")
            frame_fields["stack_file"] = stack_file
            if stack_line.isdigit():
                frame_fields["stack_line"] = int(stack_line)
        return {"raw": raw, "fields": frame_fields, "status": "parsed"}

    match = JAVA_CAUSED_BY_RE.match(stripped)
    if match:
        return {
            "raw": raw,
            "fields": {
                "line_type": "caused_by",
                "exception_type": match.group("exception"),
                "exception_message": (match.group("message") or "").strip(),
                "message": stripped,
            },
            "status": "parsed",
        }

    match = JAVA_EXCEPTION_RE.match(stripped)
    if match:
        return {
            "raw": raw,
            "fields": {
                "line_type": "exception",
                "exception_type": match.group("exception"),
                "exception_message": (match.group("message") or "").strip(),
                "message": stripped,
            },
            "status": "parsed",
        }

    match = JAVA_OMITTED_RE.match(stripped)
    if match:
        return {
            "raw": raw,
            "fields": {
                "line_type": "stack_omitted",
                "omitted_frames": int(match.group("count")),
                "message": stripped,
            },
            "status": "parsed",
        }

    return None


def extract_message_fields(message: Any) -> Dict[str, Any]:
    if not isinstance(message, str):
        return {}

    stripped = message.strip()
    if not stripped:
        return {}

    derived: Dict[str, Any] = {}
    biz_match = MESSAGE_BIZ_RE.match(stripped)
    if biz_match:
        derived["message_event"] = biz_match.group("event").strip()
        derived["biz_code"] = biz_match.group("code").strip()
        derived["biz_name"] = biz_match.group("name").strip()

    return derived


def prune_record_for_output(
    record: Dict[str, Any],
    omit_raw: bool,
    omit_empty_fields: bool,
) -> Dict[str, Any]:
    pruned = dict(record)
    if omit_raw:
        pruned.pop("raw", None)

    if omit_empty_fields:
        pruned = {
            key: value
            for key, value in pruned.items()
            if not is_empty_value(value) or key in {"line_number", "parse_status"}
        }

    return pruned


def parse_line(line: str, keep_duplicate_keys: bool = False) -> Dict[str, Any]:
    raw = line.rstrip("\r\n")
    stripped = raw.strip()
    parsed: Dict[str, Any] = {"raw": raw, "fields": {}, "status": "unparsed"}

    special_line = parse_special_line(raw, stripped)
    if special_line is not None:
        return special_line

    matches = []
    for candidate in FIELD_START_RE.finditer(raw):
        key = candidate.group("key")
        sep = candidate.group("sep")
        if sep == ":" and key.isdigit():
            continue
        matches.append(candidate)
    if not matches:
        parsed["unparsed"] = raw
        return parsed

    if len(matches) == 1:
        match = matches[0]
        key = match.group("key").lower()
        if match.group("sep") == ":" and match.group("prefix") == "" and key not in SAFE_SINGLE_COLON_KEYS:
            parsed["unparsed"] = raw
            return parsed

    fields: Dict[str, str] = {}
    duplicates: Dict[str, List[str]] = {}
    fragments: List[str] = []

    first_match = matches[0]
    leading_fragment = raw[: first_match.start()].strip()
    if leading_fragment:
        fragments.append(leading_fragment)

    for index, match in enumerate(matches):
        key = match.group("key")
        value_start = match.end()
        next_match = matches[index + 1] if index + 1 < len(matches) else None
        value_end = next_match.start() if next_match else len(raw)
        raw_value = raw[value_start:value_end]
        next_prefix = next_match.group("prefix") if next_match else ""
        value_text, detached_fragment = split_ambiguous_value(key, raw_value, next_prefix)
        value_text = strip_matching_quotes(value_text)

        if detached_fragment:
            fragments.append(detached_fragment)

        if key in fields and keep_duplicate_keys:
            duplicates.setdefault(key, [fields[key]]).append(value_text)
        fields[key] = value_text

    if not fields:
        parsed["unparsed"] = raw
        return parsed

    parsed["fields"] = fields
    if duplicates:
        parsed["duplicate_keys"] = duplicates

    if fragments:
        parsed["status"] = "partial"
        parsed["unparsed_fragment"] = " | ".join(fragment for fragment in fragments if fragment)
    else:
        parsed["status"] = "parsed"

    return parsed


def parse_datetime_value(value: str) -> Optional[str]:
    text = value.strip()
    if not text:
        return None

    if NUMERIC_TIMESTAMP_RE.fullmatch(text):
        number = int(text)
        if len(text) == 13:
            number = number / 1000
        try:
            return datetime.fromtimestamp(number).isoformat()
        except (OverflowError, OSError, ValueError):
            return None

    iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        return datetime.fromisoformat(iso_candidate).isoformat()
    except ValueError:
        pass

    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S,%f",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S,%f",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S,%f%z",
        "%Y-%m-%d %H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S,%f%z",
        "%Y-%m-%dT%H:%M:%S.%f%z",
    )
    for fmt in formats:
        try:
            return datetime.strptime(text, fmt).isoformat()
        except ValueError:
            continue

    return None


def coerce_value(key: str, value: Any, time_field_names: Optional[Sequence[str]] = None) -> Any:
    if not isinstance(value, str):
        return value

    text = value.strip()
    if text == "":
        return ""

    lower_key = key.lower()
    time_candidates = {item.lower() for item in TIME_FIELD_CANDIDATES}
    if time_field_names:
        time_candidates.update(item.lower() for item in time_field_names if item)
    if lower_key in time_candidates:
        parsed_time = parse_datetime_value(text)
        if parsed_time is not None:
            return parsed_time

    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered == "null":
        return None

    if INTEGER_RE.fullmatch(text) and not LEADING_ZERO_INTEGER_RE.fullmatch(text):
        integer_value = int(text)
        if abs(integer_value) <= MAX_SAFE_INTEGER:
            return integer_value
        return text

    integer_part = text.lstrip("+-").split(".", 1)[0]
    if FLOAT_RE.fullmatch(text):
        if len(integer_part) > 1 and integer_part.startswith("0"):
            return text
        try:
            return float(text)
        except ValueError:
            return text

    return text


def pick_field_name(
    record: Dict[str, Any],
    override: Optional[str],
    candidates: Sequence[str],
) -> Optional[str]:
    if override and override in record:
        return override
    for candidate in candidates:
        if candidate in record:
            return candidate
    return None


def normalize_record(
    parsed_line: Dict[str, Any],
    line_number: int,
    source_file: Optional[str] = None,
    time_field: Optional[str] = None,
) -> Dict[str, Any]:
    record: Dict[str, Any] = {"raw": parsed_line["raw"], "line_number": line_number}
    if source_file is not None:
        record["source_file"] = source_file

    record["parse_status"] = parsed_line["status"]
    fields = parsed_line.get("fields", {})
    time_field_names = list(TIME_FIELD_CANDIDATES)
    if time_field:
        time_field_names.append(time_field)

    for key, value in fields.items():
        record[key] = coerce_value(key, value, time_field_names=time_field_names)

    if "line_type" not in record:
        record["line_type"] = "fielded" if fields else "unparsed"

    if "duplicate_keys" in parsed_line:
        record["duplicate_keys"] = parsed_line["duplicate_keys"]

    for alias in MESSAGE_FIELD_CANDIDATES:
        if alias in record:
            normalized_message = parse_json_message(record[alias])
            record["message"] = normalized_message
            if alias != "message":
                del record[alias]
            break

    if "message" in record:
        record.update(extract_message_fields(record["message"]))

    if parsed_line["status"] == "unparsed":
        record["unparsed"] = parsed_line["raw"]
    elif parsed_line["status"] == "partial" and parsed_line.get("unparsed_fragment"):
        record["unparsed_fragment"] = parsed_line["unparsed_fragment"]

    return record


def build_stats(top_n: int) -> Dict[str, Any]:
    return {
        "total_lines": 0,
        "parsed_lines": 0,
        "partial_lines": 0,
        "failed_lines": 0,
        "level_counts": Counter(),
        "message_counts": Counter(),
        "thread_counts": Counter(),
        "event_counts": Counter(),
        "biz_code_counts": Counter(),
        "biz_name_counts": Counter(),
        "line_type_counts": Counter(),
        "empty_field_counts": Counter(),
        "earliest_time": None,
        "latest_time": None,
        "input_file_count": 0,
        "warnings": 0,
        "top_n": top_n,
    }


def update_stats(
    stats: Dict[str, Any],
    record: Dict[str, Any],
    runtime_state: RuntimeState,
    level_field: Optional[str] = None,
    time_field: Optional[str] = None,
) -> None:
    stats["total_lines"] += 1

    status = record.get("parse_status")
    if status == "parsed":
        stats["parsed_lines"] += 1
    elif status == "partial":
        stats["partial_lines"] += 1
    else:
        stats["failed_lines"] += 1

    level_name = pick_field_name(record, level_field, LEVEL_FIELD_CANDIDATES)
    if level_name:
        level_value = record.get(level_name)
        if level_value not in (None, ""):
            stats["level_counts"][str(level_value)] += 1

    if "thread" in record and record.get("thread") not in (None, ""):
        stats["thread_counts"][str(record["thread"])] += 1

    if "message_event" in record and record.get("message_event") not in (None, ""):
        stats["event_counts"][str(record["message_event"])] += 1

    if "biz_code" in record and record.get("biz_code") not in (None, ""):
        stats["biz_code_counts"][str(record["biz_code"])] += 1

    if "biz_name" in record and record.get("biz_name") not in (None, ""):
        stats["biz_name_counts"][str(record["biz_name"])] += 1

    if "line_type" in record and record.get("line_type") not in (None, ""):
        stats["line_type_counts"][str(record["line_type"])] += 1

    time_name = pick_field_name(record, time_field, TIME_FIELD_CANDIDATES)
    if time_name:
        time_value = record.get(time_name)
        if isinstance(time_value, str):
            try:
                time_obj = datetime.fromisoformat(time_value)
            except ValueError:
                time_obj = None
            if time_obj is not None:
                earliest = stats["earliest_time"]
                latest = stats["latest_time"]
                if earliest is None or time_obj < earliest:
                    stats["earliest_time"] = time_obj
                if latest is None or time_obj > latest:
                    stats["latest_time"] = time_obj

    if "message" in record:
        message_value = record["message"]
        if isinstance(message_value, (dict, list)):
            message_key = json.dumps(message_value, ensure_ascii=False, separators=(",", ":"))
        else:
            message_key = str(message_value)
        if message_key:
            stats["message_counts"][message_key] += 1

    for key, value in record.items():
        if key in {"raw", "line_number", "source_file", "parse_status", "unparsed", "unparsed_fragment"}:
            continue
        if is_empty_value(value):
            stats["empty_field_counts"][key] += 1

    stats["input_file_count"] = len(runtime_state.input_files)
    stats["warnings"] = runtime_state.warnings


def finalize_stats(stats: Dict[str, Any]) -> Dict[str, Any]:
    top_n = stats["top_n"]
    earliest = stats["earliest_time"]
    latest = stats["latest_time"]
    return {
        "total_lines": stats["total_lines"],
        "parsed_lines": stats["parsed_lines"],
        "partial_lines": stats["partial_lines"],
        "failed_lines": stats["failed_lines"],
        "level_counts": dict(stats["level_counts"]),
        "time_range": {
            "earliest": earliest.isoformat() if earliest else None,
            "latest": latest.isoformat() if latest else None,
        },
        "top_messages": [
            {"message": message, "count": count}
            for message, count in stats["message_counts"].most_common(top_n)
        ],
        "top_threads": [
            {"thread": thread, "count": count}
            for thread, count in stats["thread_counts"].most_common(top_n)
        ],
        "top_message_events": [
            {"message_event": event, "count": count}
            for event, count in stats["event_counts"].most_common(top_n)
        ],
        "top_biz_codes": [
            {"biz_code": code, "count": count}
            for code, count in stats["biz_code_counts"].most_common(top_n)
        ],
        "top_biz_names": [
            {"biz_name": name, "count": count}
            for name, count in stats["biz_name_counts"].most_common(top_n)
        ],
        "line_type_counts": dict(stats["line_type_counts"]),
        "empty_field_counts": dict(stats["empty_field_counts"]),
        "input_file_count": stats["input_file_count"],
        "warnings": stats["warnings"],
    }


def json_dump(value: Any, ensure_ascii: bool, pretty: bool) -> str:
    return json.dumps(
        value,
        ensure_ascii=ensure_ascii,
        indent=2 if pretty else None,
        separators=None if pretty else (",", ":"),
    )


def create_output_writer(
    stream: TextIO,
    format_name: str,
    ensure_ascii: bool,
    pretty: bool,
) -> OutputWriter:
    return OutputWriter(
        stream=stream,
        format_name=format_name,
        ensure_ascii=ensure_ascii,
        pretty=pretty,
    )


def write_output(writer: OutputWriter, record: Dict[str, Any]) -> None:
    if writer.format_name == "ndjson":
        writer.stream.write(json_dump(record, ensure_ascii=writer.ensure_ascii, pretty=False))
        writer.stream.write("\n")
        return

    if not writer.started:
        writer.stream.write("[\n")
        writer.started = True
    else:
        writer.stream.write(",\n")

    payload = json_dump(record, ensure_ascii=writer.ensure_ascii, pretty=writer.pretty)
    if writer.pretty:
        indented = "\n".join(f"  {line}" for line in payload.splitlines())
        writer.stream.write(indented)
    else:
        writer.stream.write(f"  {payload}")


def close_output_writer(writer: OutputWriter) -> None:
    if writer.closed:
        return

    if writer.format_name == "json-array":
        if not writer.started:
            writer.stream.write("[]")
        else:
            writer.stream.write("\n")
        writer.stream.write("]\n")
    writer.closed = True


def open_output_stream(path: Optional[Path]) -> Tuple[TextIO, bool]:
    if path is None:
        return sys.stdout, False
    handle = path.open("w", encoding="utf-8", newline="\n")
    return handle, True


def emit_summary(
    summary: Dict[str, Any],
    output_path: Optional[Path],
    ensure_ascii: bool,
    pretty: bool,
) -> None:
    stream, should_close = open_output_stream(output_path)
    try:
        stream.write(json_dump(summary, ensure_ascii=ensure_ascii, pretty=pretty))
        stream.write("\n")
    finally:
        if should_close:
            stream.close()


def determine_exit_code(runtime_state: RuntimeState, strict: bool) -> int:
    if runtime_state.file_errors:
        return EXIT_INPUT_ERROR
    if strict and (runtime_state.decode_errors or runtime_state.parse_errors):
        return EXIT_STRICT_FAILURE
    return EXIT_SUCCESS


def maybe_warn_large_json_array(
    total_lines: int,
    format_name: str,
    records_output_path: Optional[Path],
    stderr: TextIO = sys.stderr,
) -> None:
    if total_lines < LARGE_OUTPUT_LINE_THRESHOLD or format_name != "json-array":
        return

    destination = str(records_output_path) if records_output_path is not None else "stdout"
    print(
        f"INFO: large output detected ({total_lines} records) for {destination}; "
        "ndjson is recommended for batch processing",
        file=stderr,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)

    runtime_state = RuntimeState()
    stats = build_stats(top_n=args.top_n)

    writer: Optional[OutputWriter] = None
    record_stream: Optional[TextIO] = None
    should_close_record_stream = False

    try:
        if not args.summary_only:
            record_stream, should_close_record_stream = open_output_stream(args.records_output_path)
            writer = create_output_writer(
                stream=record_stream,
                format_name=args.format,
                ensure_ascii=args.ensure_ascii,
                pretty=args.pretty,
            )

        for source_file, line_number, raw_line in iter_input_lines(
            input_path=args.input_path,
            recursive=args.recursive,
            include_patterns=args.include_patterns,
            encoding=args.encoding,
            fail_on_decode_error=args.fail_on_decode_error,
            strict=args.strict,
            verbose=args.verbose,
            state=runtime_state,
            excluded_path=args.records_output_path,
        ):
            try:
                parsed_line = parse_line(
                    raw_line,
                    keep_duplicate_keys=args.keep_duplicate_keys,
                )
                record = normalize_record(
                    parsed_line=parsed_line,
                    line_number=line_number,
                    source_file=source_file,
                    time_field=args.time_field,
                )
                if args.strict and record.get("parse_status") != "parsed":
                    raise RuntimeError(
                        f"strict mode rejected line {source_file or '<stdin>'}:{line_number}"
                    )
            except Exception as exc:  # pragma: no cover - defensive guard
                runtime_state.parse_errors += 1
                message = (
                    f"line parsing failed at {source_file or '<stdin>'}:{line_number}: {exc}"
                )
                if args.strict:
                    raise RuntimeError(message) from exc
                log_warning(message, runtime_state)
                record = {
                    "raw": raw_line,
                    "line_number": line_number,
                    "parse_status": "unparsed",
                    "unparsed": raw_line,
                }
                if source_file is not None:
                    record["source_file"] = source_file

            update_stats(
                stats=stats,
                record=record,
                runtime_state=runtime_state,
                level_field=args.level_field,
                time_field=args.time_field,
            )

            if writer is not None:
                output_record = prune_record_for_output(
                    record,
                    omit_raw=args.omit_raw,
                    omit_empty_fields=args.omit_empty_fields,
                )
                write_output(writer, output_record)

        if writer is not None:
            close_output_writer(writer)

    except RuntimeError as exc:
        log_error(str(exc))
        if writer is not None:
            close_output_writer(writer)
        if should_close_record_stream and record_stream is not None:
            record_stream.close()
        return EXIT_STRICT_FAILURE if (args.strict or args.fail_on_decode_error) else EXIT_INPUT_ERROR
    finally:
        if should_close_record_stream and record_stream is not None:
            record_stream.close()

    summary = finalize_stats(stats)

    if not args.summary_only:
        maybe_warn_large_json_array(
            total_lines=summary["total_lines"],
            format_name=args.format,
            records_output_path=args.records_output_path,
        )

    if args.summary_only:
        emit_summary(
            summary=summary,
            output_path=args.effective_summary_output_path,
            ensure_ascii=args.ensure_ascii,
            pretty=args.pretty,
        )
    elif args.summary_requested:
        if args.effective_summary_output_path is not None:
            emit_summary(
                summary=summary,
                output_path=args.effective_summary_output_path,
                ensure_ascii=args.ensure_ascii,
                pretty=True,
            )
            if args.verbose:
                log_verbose(
                    f"summary written to {args.effective_summary_output_path}",
                    True,
                )
        else:
            target_stream = sys.stderr if args.records_output_path is None else sys.stdout
            target_stream.write(json_dump(summary, ensure_ascii=args.ensure_ascii, pretty=True))
            target_stream.write("\n")

    return determine_exit_code(runtime_state, strict=args.strict)


if __name__ == "__main__":
    sys.exit(main())