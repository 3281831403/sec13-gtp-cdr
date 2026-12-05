"""GTP charging data records: header, subscriber fields, closing reason and tariff."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid charging record"
STAGES = ("record", "fields", "closing", "tariff", "verdict")
RECORD_TYPES = ("pgw-cdr", "sgw-cdr")
VERSIONS = (1, 2)
RATS = ("eutran", "nr", "wlan")
CAUSES = ("abnormal", "normal", "time-limit", "volume-limit")
REASONS = ("abnormal", "normal", "time-limit", "volume-limit")
PARTIAL_REASONS = ("time-limit", "volume-limit")
FINAL_REASONS = ("abnormal", "normal")
TARIFF = {"eutran": 3, "nr": 5, "wlan": 1}
MAX_COST = 1000000
MAX_DURATION = 86400
MAX_VOLUME = 4294967295
IMSI_LEN = 15
MIN_MSISDN = 5
MAX_MSISDN = 15
APN_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"
MAX_LABELS = 4
MAX_LABEL = 63
MAX_APN = 64


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _digits(value, low, high):
    text = _text(value, high)
    if not low <= len(text) <= high:
        raise ValueError(ERROR)
    if not text.isdigit():
        raise ValueError(ERROR)
    return text


def _apn(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    labels = value.split(".")
    if not 1 <= len(labels) <= MAX_LABELS:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in APN_CHARS for char in label):
            raise ValueError(ERROR)
    return value


def canonical_record(record):
    """Serialize a submitted record into comparable canonical bytes."""
    return json.dumps(
        record, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(record):
    """Derive the lowercase hexadecimal digest of a submitted record."""
    return hashlib.sha256(canonical_record(record)).hexdigest()


def gtpcdr_profile(policy="strict"):
    """Report the vocabulary, the tariff table and the budgets."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "record_types": list(RECORD_TYPES),
        "versions": list(VERSIONS),
        "rats": list(RATS),
        "causes": list(CAUSES),
        "reasons": list(REASONS),
        "tariff": dict(TARIFF),
        "max_cost": MAX_COST,
        "max_duration": MAX_DURATION,
        "stages": list(STAGES),
    }


def parse_header(raw):
    """Check the envelope, the header triple and the volume counters."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"header", "record", "volume", "closing"}:
        raise ValueError(ERROR)
    header = raw["header"]
    if not isinstance(header, dict) or set(header) != {"record_type", "version", "sequence"}:
        raise ValueError(ERROR)
    kind = _text(header["record_type"], 16)
    if kind not in RECORD_TYPES:
        raise ValueError(ERROR)
    version = _count(header["version"], 1, 2)
    if version not in VERSIONS:
        raise ValueError(ERROR)
    volume = raw["volume"]
    if not isinstance(volume, dict) or set(volume) != {"uplink", "downlink", "duration"}:
        raise ValueError(ERROR)
    return {
        "state": "record",
        "stage": "record",
        "stages": list(STAGES[:1]),
        "source": raw,
        "header": {
            "record_type": kind,
            "version": version,
            "sequence": _count(header["sequence"], 1, MAX_VOLUME),
        },
        "volume": {
            "uplink": _count(volume["uplink"], 0, MAX_VOLUME),
            "downlink": _count(volume["downlink"], 0, MAX_VOLUME),
            "duration": _count(volume["duration"], 0, MAX_DURATION),
        },
        "record": {},
        "units": 0,
        "cost": 0,
        "reason": "",
        "partial": False,
    }


def check_fields(state):
    """Check subscriber identifiers, the access point name and the volume floor."""
    if state.get("state") != "record":
        return state
    raw = state["source"]["record"]
    if not isinstance(raw, dict) or set(raw) != {"imsi", "msisdn", "apn", "rat", "cause"}:
        raise ValueError(ERROR)
    imsi = _digits(raw["imsi"], IMSI_LEN, IMSI_LEN)
    msisdn = _digits(raw["msisdn"], MIN_MSISDN, MAX_MSISDN)
    rat = _text(raw["rat"], 16)
    if rat not in RATS:
        raise ValueError(ERROR)
    cause = _text(raw["cause"], 16)
    if cause not in CAUSES:
        raise ValueError(ERROR)
    volume = state["volume"]
    if volume["uplink"] == 0 and volume["downlink"] == 0 and volume["duration"] == 0:
        raise ValueError(ERROR)
    out = dict(state)
    out["record"] = {
        "imsi": imsi,
        "msisdn": msisdn,
        "apn": _apn(raw["apn"]),
        "rat": rat,
        "cause": cause,
    }
    out["state"] = "fields"
    out["stage"] = "fields"
    out["stages"] = list(STAGES[:2])
    return out


def check_closing(state):
    """Check the closing reason, the partial flag and the cause it reports."""
    if state.get("state") != "fields":
        return state
    raw = state["source"]["closing"]
    if not isinstance(raw, dict) or set(raw) != {"reason", "partial"}:
        raise ValueError(ERROR)
    reason = _text(raw["reason"], 16)
    if reason not in REASONS:
        raise ValueError(ERROR)
    partial = raw["partial"]
    if not isinstance(partial, bool):
        raise ValueError(ERROR)
    if partial and reason not in PARTIAL_REASONS:
        raise ValueError(ERROR)
    if not partial and reason not in FINAL_REASONS:
        raise ValueError(ERROR)
    if not partial and state["record"]["cause"] != reason:
        raise ValueError(ERROR)
    out = dict(state)
    out["reason"] = reason
    out["partial"] = partial
    out["state"] = "closing"
    out["stage"] = "closing"
    out["stages"] = list(STAGES[:3])
    return out


def tariff_of(state):
    """Round the volume up to whole kibibytes, price it and cap the charge."""
    if state.get("state") != "closing":
        return state
    volume = state["volume"]
    total = volume["uplink"] + volume["downlink"]
    units = -(-total // 1024)
    charge = units * TARIFF[state["record"]["rat"]]
    if charge > MAX_COST:
        raise ValueError(ERROR)
    cost = charge if state["record"]["cause"] == "normal" else 0
    out = dict(state)
    out["units"] = units
    out["cost"] = cost
    out["total"] = total
    out["state"] = "tariffed"
    out["stage"] = "tariff"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    cut = STAGES.index(stage) + 1
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[:cut]),
        "units": 0,
        "cost": 0,
        "total": 0,
        "decision": "",
        "digest": "",
    }


def run_cdr(raw, policy="strict"):
    """Walk record, fields, closing, tariff and verdict."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("record", "malformed_record")
    try:
        parsed = parse_header(raw)
    except ValueError:
        return _reject("record", "malformed_record")
    try:
        filled = check_fields(parsed)
    except ValueError:
        return _reject("fields", "subscriber_refused")
    try:
        closed = check_closing(filled)
    except ValueError:
        return _reject("closing", "reason_refused")
    try:
        billed = tariff_of(closed)
    except ValueError:
        return _reject("tariff", "tariff_overflow")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "units": billed["units"],
        "cost": billed["cost"],
        "total": billed["total"],
        "imsi": billed["record"]["imsi"],
        "rat": billed["record"]["rat"],
        "closing": billed["reason"],
        "decision": "partial" if billed["partial"] else "closed",
        "policy": policy,
        "digest": digest_of(raw),
    }