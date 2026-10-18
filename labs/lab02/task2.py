import argparse
import json
import logging
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

logger = logging.getLogger("pii_scanner")

CATEGORIES = ("email", "card", "phone", "ip")
PATTERN_CHOICES = ("all", "email", "card", "phone", "ip")
DEFAULT_OUT_JSON = "labs/lab02/data/pii_scan_summary.json"
MIN_PHONE_DIGITS = 9

PATTERNS = {
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "card": re.compile(r"\b(?:\d{4}[ -]){3}\d{4}\b|\b\d{13,16}\b"),
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "phone": re.compile(r"(?<![\d.])\+?\d[\d ()-]{7,}\d(?![\d.])"),
}

CATEGORY_TITLES = {
    "email": "Email Addresses",
    "card": "Credit Card Numbers",
    "phone": "Phone Numbers",
    "ip": "IPv4 Addresses",
}

PRIORITY = {"email": 0, "card": 1, "ip": 2, "phone": 3}


@dataclass
class ScanConfig:
    scan_dir: Path
    patterns: tuple
    mask: bool
    out_json: Path


@dataclass
class PiiFinding:
    file: str
    line: int
    category: str
    value: str


@dataclass
class ScanResult:
    scanned_files: int = 0
    totals: Counter = field(default_factory=Counter)
    findings: list = field(default_factory=list)


def luhn_valid(digits):
    total = 0
    reverse = digits[::-1]
    for index, char in enumerate(reverse):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def valid_ip(value):
    parts = value.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def mask_email(value):
    local, _, domain = value.partition("@")
    if len(local) <= 2:
        hidden = "*" * len(local)
    else:
        hidden = f"{local[0]}****{local[-1]}"
    return f"{hidden}@{domain}"


def mask_card(value):
    digits = re.sub(r"\D", "", value)
    return f"{digits[:4]}-****-****-{digits[-4:]}"


def mask_phone(value):
    digits = [char for char in value if char.isdigit()]
    keep = 4
    result = []
    masked_so_far = 0
    to_mask = max(len(digits) - keep, 0)
    for char in value:
        if char.isdigit() and masked_so_far < to_mask:
            result.append("*")
            masked_so_far += 1
        else:
            result.append(char)
    return "".join(result)


def mask_ip(value):
    octets = value.split(".")
    return f"{octets[0]}.{octets[1]}.*.*"


MASKERS = {
    "email": mask_email,
    "card": mask_card,
    "phone": mask_phone,
    "ip": mask_ip,
}


def render_value(category, raw, mask):
    if mask:
        return MASKERS[category](raw)
    return raw


def find_in_line(line, active):
    candidates = []
    for category in active:
        pattern = PATTERNS[category]
        for match in pattern.finditer(line):
            raw = match.group(0)
            if category == "card" and not luhn_valid(re.sub(r"\D", "", raw)):
                continue
            if category == "ip" and not valid_ip(raw):
                continue
            if (
                category == "phone"
                and sum(ch.isdigit() for ch in raw) < MIN_PHONE_DIGITS
            ):
                continue
            candidates.append((match.start(), match.end(), category, raw))
    candidates.sort(key=lambda item: (item[0], PRIORITY[item[2]]))
    accepted = []
    for start, end, category, raw in candidates:
        if any(
            start < kept_end and end > kept_start
            for kept_start, kept_end, _, _ in accepted
        ):
            continue
        accepted.append((start, end, category, raw))
    accepted.sort(key=lambda item: item[0])
    return [(category, raw) for _, _, category, raw in accepted]


def iter_files(scan_dir):
    for path in sorted(scan_dir.rglob("*")):
        if path.is_file():
            yield path


def scan_file(path, active, mask, result):
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        logger.error("Не вдалося прочитати %s: %s", path, error)
        return
    for number, line in enumerate(text.splitlines(), start=1):
        for category, raw in find_in_line(line, active):
            result.totals[category] += 1
            result.findings.append(
                PiiFinding(
                    str(path), number, category, render_value(category, raw, mask)
                )
            )


def run_scan(config):
    scan_dir = Path(config.scan_dir)
    logger.info("Scanning directory %s for unmasked PII data...", scan_dir)
    if not scan_dir.exists():
        logger.error("Директорія не існує: %s", scan_dir)
        raise FileNotFoundError(scan_dir)
    active = [c for c in CATEGORIES if c in config.patterns]
    result = ScanResult()
    for path in iter_files(scan_dir):
        result.scanned_files += 1
        scan_file(path, active, config.mask, result)
    logger.info("Scanned %d files.", result.scanned_files)
    total_matches = sum(result.totals.values())
    if total_matches:
        logger.warning("Unmasked PII found in plaintext logs!")
    save_report(config, result, active)
    return result


def save_report(config, result, active):
    out_path = Path(config.out_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "scan_dir": str(Path(config.scan_dir)),
        "generated_at": datetime.now(UTC).isoformat(),
        "patterns": list(active),
        "masked": config.mask,
        "scanned_files": result.scanned_files,
        "totals": {category: result.totals.get(category, 0) for category in active},
        "findings": [asdict(item) for item in result.findings],
    }
    out_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    logger.info("Sanitized report saved to %s", out_path)


def print_console_summary(config, result, active):
    print("\n=== Detected Sensitive Data (PII) ===")
    width = max(len(CATEGORY_TITLES[c]) for c in active)
    for category in active:
        title = CATEGORY_TITLES[category].ljust(width)
        print(f"{title}: {result.totals.get(category, 0)} matches")
    print("\n=== Sample Findings ===")
    if not result.findings:
        print("No PII detected.")
        return
    by_line = {}
    for finding in result.findings:
        by_line.setdefault((finding.file, finding.line), []).append(finding)
    for (file_path, line), findings in list(by_line.items())[:3]:
        print(f"[PII FOUND] File: {file_path} (Line {line})")
        for finding in findings:
            label = CATEGORY_TITLES[finding.category].ljust(width)
            print(f"  {label}: {finding.value}")


def add_scanner_arguments(parser):
    parser.add_argument("--scan-dir", default="labs/lab02/data/scan")
    parser.add_argument("--patterns", choices=PATTERN_CHOICES, default="all")
    parser.add_argument("--mask", action="store_true")
    parser.add_argument("--out-json", default=DEFAULT_OUT_JSON)
    return parser


def config_from_args(args):
    selected = CATEGORIES if args.patterns == "all" else (args.patterns,)
    return ScanConfig(
        scan_dir=Path(args.scan_dir),
        patterns=tuple(selected),
        mask=args.mask,
        out_json=Path(args.out_json),
    )


def configure_logging():
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def execute(config):
    result = run_scan(config)
    active = [c for c in CATEGORIES if c in config.patterns]
    print_console_summary(config, result, active)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="PII Exfiltration Scanner (варіант 13)"
    )
    add_scanner_arguments(parser)
    args = parser.parse_args(argv)
    configure_logging()
    config = config_from_args(args)
    try:
        execute(config)
    except FileNotFoundError:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
