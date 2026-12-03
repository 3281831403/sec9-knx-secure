"""Public smoke tests for KNX Secure telegrams."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from knx_secure import (
    check_group,
    check_individual,
    check_key,
    check_seq,
    decide,
    evaluate,
    parse_telegram,
    telegram_mac,
)

KEY = "00112233445566ff"
PAYLOAD = "0102"
TEL = "src=1.1.1; dst=1/2/3; apci=GroupValueWrite; seq=7"


def mac(key=KEY, src="1.1.1", dst="1/2/3", seq=7, payload=PAYLOAD):
    message = "|".join((src, dst, str(seq), payload))
    return hmac.new(key.encode("ascii"), message.encode("ascii"),
                    hashlib.sha256).hexdigest()[:16]


def held(stage, reason, mac_value=None, apci=None, seq=None):
    return {
        "verdict": "none",
        "stage": stage,
        "reason": reason,
        "mac": mac_value,
        "apci": apci,
        "seq": seq,
    }


def test_telegram_parsing_is_strict() -> None:
    parsed = parse_telegram(TEL)
    assert parsed["src"] == "1.1.1"
    assert parsed["dst"] == "1/2/3"
    assert parsed["apci"] == "groupvaluewrite"
    assert parsed["seq"] == "7"
    with pytest.raises(ValueError):
        parse_telegram(TEL + "; seq=8")
    with pytest.raises(ValueError):
        parse_telegram(TEL + "; zone=1")
    with pytest.raises(ValueError):
        parse_telegram("src=1.1.1; dst=1/2/3; apci=groupvalueread")


def test_address_ranges_are_inclusive() -> None:
    assert check_individual("15.15.255") == "15.15.255"
    assert check_group("31/7/255") == "31/7/255"
    for bad in ("16.1.1", "1.16.1", "1.1.256", "1.1", "1.1.1.1", "01.1.1"):
        with pytest.raises(ValueError):
            check_individual(bad)
    for bad in ("32/1/1", "1/8/1", "1/1/256", "1/1", "01/1/1"):
        with pytest.raises(ValueError):
            check_group(bad)


def test_sequence_and_key_are_canonical() -> None:
    assert check_seq("0") == 0
    assert check_seq("63") == 63
    assert check_key(KEY.upper()) == KEY
    for bad in ("64", "007", "-1", "1e1"):
        with pytest.raises(ValueError):
            check_seq(bad)
    with pytest.raises(ValueError):
        check_key(KEY[:15])


def test_mac_binds_destination_and_payload() -> None:
    assert telegram_mac(KEY, "1.1.1", "1/2/3", "7", PAYLOAD) == mac()
    assert len(mac()) == 16
    assert telegram_mac(KEY, "1.1.1", "1/2/4", "7", PAYLOAD) != mac()
    assert telegram_mac(KEY, "1.1.1", "1/2/3", "7", "0103") != mac()
    assert decide("devicemanagement") == "secured"
    assert decide("memorywrite") == "secured"
    assert decide("groupvalueread") == "plain"
    with pytest.raises(ValueError):
        decide("firmwareupdate")


def test_pipeline_allow_and_atomic_class_failure() -> None:
    assert evaluate(TEL, {"key": KEY, "payload": PAYLOAD}) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "mac": mac(),
        "apci": "groupvaluewrite",
        "seq": 7,
    }
    unknown = "src=1.1.1; dst=1/2/3; apci=FirmwareUpdate; seq=7"
    assert evaluate(unknown, {"key": KEY, "payload": PAYLOAD}) == held(
        "class", "bad_apci", seq=7)
    assert evaluate(TEL, {"key": KEY[:15], "payload": PAYLOAD}) == held(
        "mac", "bad_mac", apci="groupvaluewrite", seq=7)