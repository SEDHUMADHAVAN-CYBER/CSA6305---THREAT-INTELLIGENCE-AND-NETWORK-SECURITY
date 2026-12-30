#!/usr/bin/env python3
"""Small, offline threat-intelligence triage prototype for the hospital assessment."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse


DATA_DIR = Path(__file__).parent / "data"
THREAT_REGISTER = DATA_DIR / "threats.json"
ASSET_IDS = {f"AR-{number:02d}" for number in range(1, 12)}
SOURCE_GRADES = set("ABCDEF")
INFORMATION_GRADES = {str(number) for number in range(1, 7)}
CONFIDENCE_LEVELS = {"high", "medium", "low"}
TLP_LABELS = {"TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"}


class InputError(ValueError):
    """Raised when an input file does not conform to the prototype's schema."""


@dataclass(frozen=True)
class Threat:
    threat_id: str
    name: str
    zone: str
    asset: str
    likelihood: int
    impact: int
    cia: tuple[str, ...]

    @property
    def score(self) -> int:
        return risk_score(self.likelihood, self.impact)

    @property
    def severity(self) -> str:
        return risk_severity(self.score)


@dataclass(frozen=True)
class Indicator:
    indicator_id: str
    indicator_type: str
    value: str
    affected_assets: tuple[str, ...]
    source_reliability: str
    information_credibility: str
    confidence: str
    first_seen: datetime
    expires_at: datetime
    tlp: str


def risk_score(likelihood: int, impact: int) -> int:
    """Return a 1–25 likelihood × impact score, rejecting out-of-range values."""
    for label, value in (("likelihood", likelihood), ("impact", impact)):
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 5:
            raise ValueError(f"{label} must be an integer from 1 through 5")
    return likelihood * impact


def risk_severity(score: int) -> str:
    if isinstance(score, bool) or not isinstance(score, int) or not 1 <= score <= 25:
        raise ValueError("risk score must be an integer from 1 through 25")
    if score >= 20:
        return "Critical"
    if score >= 12:
        return "High"
    if score >= 6:
        return "Medium"
    return "Low"


def parse_datetime(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise InputError(f"{field} must be an ISO-8601 timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        result = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise InputError(f"{field} must be an ISO-8601 timestamp") from exc
    if result.tzinfo is None or result.utcoffset() is None:
        raise InputError(f"{field} must include a timezone")
    return result.astimezone(timezone.utc)


def validate_indicator_value(indicator_type: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InputError("indicator value must be a non-empty string")
    value = value.strip()
    if indicator_type == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise InputError(f"invalid IP indicator: {value}") from exc
    elif indicator_type == "domain":
        candidate = value.rstrip(".")
        if len(candidate) > 253 or not candidate:
            raise InputError("invalid domain indicator")
        labels = candidate.split(".")
        if any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
            for label in labels
        ):
            raise InputError(f"invalid domain indicator: {value}")
    elif indicator_type == "url":
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise InputError("URL indicators must use http or https and include a hostname")
    elif indicator_type == "sha256":
        if not re.fullmatch(r"[A-Fa-f0-9]{64}", value):
            raise InputError("SHA-256 indicators must contain exactly 64 hexadecimal characters")
    else:
        raise InputError(f"unsupported indicator type: {indicator_type}")
    return value


def parse_indicator(raw: Any) -> Indicator:
    if not isinstance(raw, dict):
        raise InputError("each indicator must be a JSON object")
    required = {
        "id",
        "type",
        "value",
        "affected_assets",
        "source_reliability",
        "information_credibility",
        "confidence",
        "first_seen",
        "expires_at",
        "tlp",
    }
    missing = sorted(required - raw.keys())
    if missing:
        raise InputError(f"indicator is missing required fields: {', '.join(missing)}")

    indicator_id = raw["id"]
    if not isinstance(indicator_id, str) or not indicator_id.strip():
        raise InputError("id must be a non-empty string")
    indicator_type = raw["type"]
    if not isinstance(indicator_type, str):
        raise InputError("type must be a string")
    value = validate_indicator_value(indicator_type, raw["value"])

    assets = raw["affected_assets"]
    if not isinstance(assets, list) or not all(isinstance(item, str) for item in assets):
        raise InputError("affected_assets must be a list of asset requirement IDs")
    unknown_assets = sorted(set(assets) - ASSET_IDS)
    if unknown_assets:
        raise InputError(f"unknown affected asset IDs: {', '.join(unknown_assets)}")

    reliability = raw["source_reliability"]
    if not isinstance(reliability, str) or reliability not in SOURCE_GRADES:
        raise InputError("source_reliability must be one of A, B, C, D, E, or F")
    if isinstance(raw["information_credibility"], bool):
        raise InputError("information_credibility must be a grade from 1 through 6")
    credibility = str(raw["information_credibility"])
    if credibility not in INFORMATION_GRADES:
        raise InputError("information_credibility must be a grade from 1 through 6")
    confidence = raw["confidence"]
    if not isinstance(confidence, str) or confidence not in CONFIDENCE_LEVELS:
        raise InputError("confidence must be high, medium, or low")
    tlp = raw["tlp"]
    if not isinstance(tlp, str) or tlp not in TLP_LABELS:
        raise InputError(f"tlp must be one of: {', '.join(sorted(TLP_LABELS))}")

    first_seen = parse_datetime(raw["first_seen"], "first_seen")
    expires_at = parse_datetime(raw["expires_at"], "expires_at")
    if expires_at <= first_seen:
        raise InputError("expires_at must be later than first_seen")

    return Indicator(
        indicator_id=indicator_id.strip(),
        indicator_type=indicator_type,
        value=value,
        affected_assets=tuple(sorted(set(assets))),
        source_reliability=reliability,
        information_credibility=credibility,
        confidence=confidence,
        first_seen=first_seen,
        expires_at=expires_at,
        tlp=tlp,
    )


def recommended_action(indicator_type: str) -> str:
    actions = {
        "ip": "Review a scoped firewall or SIEM rule with the network owner; do not block automatically.",
        "domain": "Review e-mail gateway, DNS, or WAF controls with the service owner; confirm shared-service impact.",
        "url": "Review e-mail gateway or WAF controls with the service owner; validate the full URL before action.",
        "sha256": "Search endpoint telemetry; quarantine only after host and clinical-impact review.",
    }
    return actions[indicator_type]


def triage_indicator(indicator: Indicator, now: Optional[datetime] = None) -> dict[str, Any]:
    """Return a human-review disposition; this function never changes controls."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must include a timezone")

    reasons: list[str] = []
    if indicator.expires_at <= now.astimezone(timezone.utc):
        disposition = "EXPIRED"
        reasons.append("indicator is past its expiry time")
    elif indicator.first_seen > now.astimezone(timezone.utc):
        disposition = "HOLD"
        reasons.append("first_seen is in the future; verify the source timestamp and provenance")
    elif not indicator.affected_assets:
        disposition = "HOLD"
        reasons.append("no affected hospital asset is identified")
    elif (
        indicator.source_reliability not in {"A", "B", "C"}
        or indicator.information_credibility not in {"1", "2", "3"}
        or indicator.confidence == "low"
    ):
        disposition = "HOLD"
        reasons.append("source quality, information credibility, or confidence is insufficient")
    else:
        disposition = "REVIEW_REQUIRED"
        reasons.append("indicator passed basic quality and relevance checks; owner approval is still required")

    return {
        "id": indicator.indicator_id,
        "type": indicator.indicator_type,
        "value": indicator.value,
        "affected_assets": list(indicator.affected_assets),
        "source_grade": f"{indicator.source_reliability}{indicator.information_credibility}",
        "confidence": indicator.confidence,
        "tlp": indicator.tlp,
        "disposition": disposition,
        "reasons": reasons,
        "recommended_action": recommended_action(indicator.indicator_type),
        "automatic_enforcement": False,
    }


def load_json(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8") as file:
            return json.load(file)
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {path}: {exc}") from exc


def load_threats(path: Path = THREAT_REGISTER) -> list[Threat]:
    raw_threats = load_json(path)
    if not isinstance(raw_threats, list):
        raise InputError("threat register must be a JSON array")
    threats: list[Threat] = []
    seen_ids: set[str] = set()
    for raw in raw_threats:
        if not isinstance(raw, dict):
            raise InputError("each threat must be a JSON object")
        try:
            threat_id = raw["id"]
            name = raw["name"]
            zone = raw["zone"]
            asset = raw["asset"]
            likelihood = raw["likelihood"]
            impact = raw["impact"]
            cia = raw["cia"]
        except KeyError as exc:
            raise InputError(f"threat is missing required field: {exc.args[0]}") from exc
        if not all(isinstance(value, str) and value.strip() for value in (threat_id, name, zone, asset)):
            raise InputError("threat id, name, zone, and asset must be non-empty strings")
        if threat_id in seen_ids:
            raise InputError(f"duplicate threat ID: {threat_id}")
        if (
            not isinstance(cia, list)
            or not cia
            or any(not isinstance(item, str) or item not in {"C", "I", "A"} for item in cia)
        ):
            raise InputError(f"{threat_id}: cia must be a non-empty list containing only C, I, or A")
        try:
            risk_score(likelihood, impact)
        except ValueError as exc:
            raise InputError(f"{threat_id}: {exc}") from exc
        seen_ids.add(threat_id)
        threats.append(
            Threat(
                threat_id=threat_id,
                name=name,
                zone=zone,
                asset=asset,
                likelihood=likelihood,
                impact=impact,
                cia=tuple(cia),
            )
        )
    return sorted(threats, key=lambda threat: (-threat.score, threat.threat_id))


def command_score(args: argparse.Namespace) -> int:
    score = risk_score(args.likelihood, args.impact)
    print(json.dumps({"likelihood": args.likelihood, "impact": args.impact, "score": score, "severity": risk_severity(score)}))
    return 0


def command_threats(args: argparse.Namespace) -> int:
    threats = load_threats(Path(args.file))
    if args.zone:
        threats = [threat for threat in threats if threat.zone.casefold() == args.zone.casefold()]
    if not threats:
        print("No threats match the selected zone.", file=sys.stderr)
        return 1
    print(f"{'ID':<8} {'SCORE':>5} {'SEVERITY':<10} {'ZONE':<20} {'CIA':<5} THREAT")
    for threat in threats:
        print(
            f"{threat.threat_id:<8} {threat.score:>5} {threat.severity:<10} "
            f"{threat.zone:<20} {''.join(threat.cia):<5} {threat.name}"
        )
    return 0


def command_triage(args: argparse.Namespace) -> int:
    raw = load_json(Path(args.file))
    if not isinstance(raw, list):
        raise InputError("indicator file must be a JSON array")
    now = parse_datetime(args.now, "--now") if args.now else datetime.now(timezone.utc)
    results = [triage_indicator(parse_indicator(item), now) for item in raw]
    print(json.dumps(results, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Offline hospital threat-register scoring and intelligence triage prototype."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    score_parser = subparsers.add_parser("score", help="score a likelihood × impact pair")
    score_parser.add_argument("--likelihood", type=int, required=True, choices=range(1, 6))
    score_parser.add_argument("--impact", type=int, required=True, choices=range(1, 6))
    score_parser.set_defaults(handler=command_score)

    threats_parser = subparsers.add_parser("threats", help="list the prioritized sample threat register")
    threats_parser.add_argument("--file", default=str(THREAT_REGISTER), help="path to a threat-register JSON file")
    threats_parser.add_argument("--zone", help="show only an exact zone name (case-insensitive)")
    threats_parser.set_defaults(handler=command_threats)

    triage_parser = subparsers.add_parser("triage", help="review indicators from a JSON file without enforcing controls")
    triage_parser.add_argument("file", help="path to an indicator JSON array")
    triage_parser.add_argument("--now", help="override current time with an ISO-8601 timestamp for testing")
    triage_parser.set_defaults(handler=command_triage)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        parser.error(str(exc))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
