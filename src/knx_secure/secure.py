"""KNX Secure telegram parsing, address checks and message authentication.

Individual and group addresses are dotted decimal triples with tight ranges.
The application service decides whether a telegram must be secured, and the
authentication code binds key, addresses, sequence number and payload.
"""

from __future__ import annotations

import hashlib
import hmac

APCI = ("groupvalueread", "groupvaluewrite", "devicemanagement", "memorywrite")
SECURE_APCI = ("devicemanagement", "memorywrite")
TELEGRAM_FIELDS = ("src", "dst", "apci", "seq")
_HEX = set("0123456789abcdef")
_DIGITS = set("0123456789")
_ERROR = "invalid knx secure input"


def _parts(value, count):
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    pieces = value.split(".")
    if len(pieces) != count:
        raise ValueError(_ERROR)
    numbers = []
    for piece in pieces:
        if not piece.isascii() or not piece.isdigit():
            raise ValueError(_ERROR)
        if len(piece) > 1 and piece[0] == "0":
            raise ValueError(_ERROR)
        numbers.append(int(piece))
    return numbers


def check_individual(value):
    """Return a canonical area.line.device address."""
    area, line, device = _parts(value, 3)
    if not 0 <= area <= 15 or not 0 <= line <= 15 or not 0 <= device <= 255:
        raise ValueError(_ERROR)
    return str(area) + "." + str(line) + "." + str(device)


def check_group(value):
    """Return a canonical main/middle/sub group address."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    pieces = value.split("/")
    if len(pieces) != 3:
        raise ValueError(_ERROR)
    numbers = []
    for piece in pieces:
        if not piece.isascii() or not piece.isdigit():
            raise ValueError(_ERROR)
        if len(piece) > 1 and piece[0] == "0":
            raise ValueError(_ERROR)
        numbers.append(int(piece))
    main, middle, sub = numbers
    if not 0 <= main <= 31 or not 0 <= middle <= 7 or not 0 <= sub <= 255:
        raise ValueError(_ERROR)
    return str(main) + "/" + str(middle) + "/" + str(sub)


def check_seq(value):
    """Return the sequence number from zero to sixty three."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    if not value.isascii() or not value.isdigit():
        raise ValueError(_ERROR)
    if len(value) > 1 and value[0] == "0":
        raise ValueError(_ERROR)
    if len(value) > 2:
        raise ValueError(_ERROR)
    number = int(value)
    if not 0 <= number <= 63:
        raise ValueError(_ERROR)
    return number


def check_key(value):
    """Return the lowercase sixteen digit tool key."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip().lower()
    if len(text) != 16 or not set(text) <= _HEX:
        raise ValueError(_ERROR)
    return text


def parse_telegram(text):
    """Split the telegram; the application service is normalised."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key not in TELEGRAM_FIELDS:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
    for name in TELEGRAM_FIELDS:
        if name not in fields:
            raise ValueError(_ERROR)
    return {
        "src": fields["src"],
        "dst": fields["dst"],
        "apci": fields["apci"].lower(),
        "seq": fields["seq"],
    }


def decide(apci):
    """Return secured or plain for one application service."""
    if apci not in APCI:
        raise ValueError(_ERROR)
    if apci in SECURE_APCI:
        return "secured"
    return "plain"


def telegram_mac(key, src, dst, seq, payload):
    """Return the sixteen digit code binding the whole telegram."""
    key = check_key(key)
    src = check_individual(src)
    dst = check_group(dst)
    number = check_seq(seq)
    if not isinstance(payload, str) or not 1 <= len(payload) <= 32:
        raise ValueError(_ERROR)
    if not payload.isascii():
        raise ValueError(_ERROR)
    message = "|".join((src, dst, str(number), payload))
    digest = hmac.new(key.encode("ascii"), message.encode("ascii"),
                      hashlib.sha256).hexdigest()
    code = digest[:16]
    if len(code) < 16:
        raise ValueError(_ERROR)
    return code


def evaluate(text, ctx):
    """Walk parse, src, dst, seq, class, mac and settle in that order."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "mac": None,
        "apci": None,
        "seq": None,
    }
    if not isinstance(ctx, dict):
        return result
    try:
        frame = parse_telegram(text)
    except (ValueError, TypeError):
        return result
    result["stage"] = "src"
    result["reason"] = "bad_src"
    try:
        check_individual(frame["src"])
    except ValueError:
        return result
    result["stage"] = "dst"
    result["reason"] = "bad_dst"
    try:
        check_group(frame["dst"])
    except ValueError:
        return result
    result["stage"] = "seq"
    result["reason"] = "bad_seq"
    try:
        seq = check_seq(frame["seq"])
    except ValueError:
        return result
    result["seq"] = seq
    result["stage"] = "class"
    result["reason"] = "bad_apci"
    apci = frame["apci"]
    if apci not in APCI:
        return result
    result["apci"] = apci
    result["stage"] = "mac"
    result["reason"] = "bad_mac"
    try:
        mac = telegram_mac(ctx["key"], frame["src"], frame["dst"], frame["seq"],
                           ctx["payload"])
    except (ValueError, KeyError, TypeError):
        return result
    result["mac"] = mac
    result["verdict"] = "allow"
    result["stage"] = "settle"
    result["reason"] = ""
    return result