"""Public smoke tests for the GTP charging record chain."""

from __future__ import annotations

import hashlib

import pytest

from gtpcdr import (
    STAGES,
    canonical_record,
    check_closing,
    check_fields,
    digest_of,
    gtpcdr_profile,
    parse_header,
    run_cdr,
    tariff_of,
)

IMSI = "310150123456789"


def record(
    imsi=IMSI,
    msisdn="14155550123",
    apn="internet.corp",
    rat="eutran",
    cause="normal",
    uplink=2048,
    downlink=1024,
    duration=60,
    reason="normal",
    partial=False,
    version=2,
    sequence=17,
    kind="pgw-cdr",
):
    return {
        "header": {"record_type": kind, "version": version, "sequence": sequence},
        "record": {"imsi": imsi, "msisdn": msisdn, "apn": apn, "rat": rat, "cause": cause},
        "volume": {"uplink": uplink, "downlink": downlink, "duration": duration},
        "closing": {"reason": reason, "partial": partial},
    }


def headed(raw):
    return parse_header(raw)


def filled(raw):
    return check_fields(headed(raw))


def closed(raw):
    return check_closing(filled(raw))


def test_profile_table_and_canonical_digest():
    front = gtpcdr_profile()
    assert front["versions"] == [1, 2]
    assert front["rats"] == ["eutran", "nr", "wlan"]
    assert front["tariff"] == {"eutran": 3, "nr": 5, "wlan": 1}
    assert front["max_cost"] == 1000000 and front["max_duration"] == 86400
    assert front["reasons"] == ["abnormal", "normal", "time-limit", "volume-limit"]
    assert front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        gtpcdr_profile("half")

    assert canonical_record({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    raw = record()
    assert digest_of(raw) == hashlib.sha256(canonical_record(raw)).hexdigest()
    one = headed(raw)
    assert one["state"] == "record" and one["stages"] == ["record"]
    assert one["volume"] == {"uplink": 2048, "downlink": 1024, "duration": 60}
    assert one["header"]["sequence"] == 17


def test_header_and_volume_bounds():
    with pytest.raises(ValueError):
        headed(record(version=3))
    with pytest.raises(ValueError):
        headed(record(version=0))
    with pytest.raises(ValueError):
        headed(record(kind="sgw-session"))
    with pytest.raises(ValueError):
        headed(record(sequence=0))
    with pytest.raises(ValueError):
        headed(record(uplink=-1))
    with pytest.raises(ValueError):
        headed(record(duration=86401))
    with pytest.raises(ValueError):
        headed(record(downlink=4294967296))
    with pytest.raises(ValueError):
        headed(dict(record(), extra=1))
    with pytest.raises(ValueError):
        headed({"header": {"record_type": "pgw-cdr", "version": 2}})

    assert headed(record(version=1))["header"]["version"] == 1
    assert headed(record(duration=0, uplink=0, downlink=0))["volume"]["duration"] == 0
    with pytest.raises(ValueError):
        filled(record(uplink=0, downlink=0, duration=0))
    assert filled(record(uplink=0, downlink=0, duration=7))["record"]["imsi"] == IMSI


def test_subscriber_fields_and_volume_floor():
    with pytest.raises(ValueError):
        filled(record(imsi="31015012345678"))
    with pytest.raises(ValueError):
        filled(record(imsi="3101501234567890"))
    with pytest.raises(ValueError):
        filled(record(imsi="31015012345678a"))
    with pytest.raises(ValueError):
        filled(record(msisdn="1415555O123"))
    with pytest.raises(ValueError):
        filled(record(msisdn="1234"))
    with pytest.raises(ValueError):
        filled(record(rat="geran"))
    with pytest.raises(ValueError):
        filled(record(cause="cleared"))



def test_closing_reason_consistency():
    with pytest.raises(ValueError):
        closed(record(reason="normal", partial=True))
    with pytest.raises(ValueError):
        closed(record(reason="time-limit", partial=False))
    with pytest.raises(ValueError):
        closed(record(reason="abnormal", partial=False, cause="normal"))
    with pytest.raises(ValueError):
        closed(record(reason="billing", partial=False))
    with pytest.raises(ValueError):
        closed(record(partial="yes"))

    partial = closed(record(reason="volume-limit", partial=True, cause="volume-limit"))
    assert partial["partial"] is True and partial["stages"] == list(STAGES[:3])
    final = closed(record(reason="abnormal", partial=False, cause="abnormal"))
    assert final["partial"] is False and final["reason"] == "abnormal"
    with pytest.raises(ValueError):
        closed(record(apn="internet.-corp"))
    with pytest.raises(ValueError):
        closed(record(apn="Internet.corp"))
    assert closed(record(apn="a.b.c"))["record"]["apn"] == "a.b.c"


def test_tariff_rounding_cap_and_rollback():
    three = tariff_of(closed(record()))
    assert three["units"] == 3 and three["cost"] == 9 and three["total"] == 3072
    half = tariff_of(closed(record(uplink=1500, downlink=0)))
    assert half["units"] == 2 and half["cost"] == 6
    exact = tariff_of(closed(record(uplink=1024, downlink=0)))
    assert exact["units"] == 1 and exact["cost"] == 3
    wlan = tariff_of(closed(record(rat="wlan", uplink=1024, downlink=0)))
    assert wlan["cost"] == 1
    free = tariff_of(closed(record(cause="abnormal", reason="abnormal", uplink=4096, downlink=0)))
    assert free["cost"] == 0 and free["units"] == 4
    with pytest.raises(ValueError):
        tariff_of(closed(record(uplink=4294967295, downlink=4294967295)))

    out = run_cdr(dict(record(), extra=1))
    assert out["state"] == "rejected" and out["stage"] == "record"
    assert out["stages"] == ["record"]
    assert out["units"] == 0 and out["cost"] == 0 and out["total"] == 0
    assert out["decision"] == "" and out["digest"] == ""
    out = run_cdr(record(imsi="31015012345678"))
    assert out["stage"] == "fields" and out["stages"] == list(STAGES[:2])
    out = run_cdr(record(reason="normal", partial=True))
    assert out["stage"] == "closing" and out["stages"] == list(STAGES[:3])
    out = run_cdr(record(uplink=4294967295, downlink=4294967295))
    assert out["stage"] == "tariff" and out["stages"] == list(STAGES[:4])

    done = run_cdr(record())
    assert done["state"] == "published" and done["stages"] == list(STAGES)
    assert done["units"] == 3 and done["cost"] == 9 and done["decision"] == "closed"
    assert done["digest"] == digest_of(record())
    with pytest.raises(ValueError):
        run_cdr(record(), "half")