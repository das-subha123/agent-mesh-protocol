"""ADD-CORE-00 conformance suite for the Python implementation.

Every assertion here is driven by ``test-vectors/core/``, the same files the
TypeScript implementation runs against. A change that passes one language's
suite but not the other's is a spec bug, not a port bug.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentmesh.core import (
    AddError,
    canonicalize,
    create_signer,
    decode_base58btc,
    decode_base64url,
    decode_multibase,
    did_key_to_public_key,
    encode_base58btc,
    encode_base64url,
    encode_multibase,
    envelope_digest,
    envelope_signing_input,
    is_did_key,
    key_pair_from_secret_key,
    public_key_to_did_key,
    sign_envelope,
    verify_envelope,
)

VECTOR_DIR = Path(__file__).resolve().parents[2] / "test-vectors" / "core"


def load(name: str) -> dict[str, Any]:
    return json.loads((VECTOR_DIR / name).read_text(encoding="utf-8"))


def ids(vectors: list[dict[str, Any]]) -> list[str]:
    return [v["name"] for v in vectors]


# ---------------------------------------------------------------------------
# §4.1 base58btc
# ---------------------------------------------------------------------------
BASE58 = load("base58btc.json")["vectors"]


@pytest.mark.parametrize("vector", BASE58, ids=ids(BASE58))
def test_base58btc_roundtrip(vector: dict[str, Any]) -> None:
    raw = bytes.fromhex(vector["hex"])
    assert encode_base58btc(raw) == vector["encoded"]
    assert decode_base58btc(vector["encoded"]) == raw


@pytest.mark.parametrize("bad", ["0", "I", "O", "l", "+", "/"])
def test_base58btc_rejects_ambiguous_characters(bad: str) -> None:
    # 0, I, O and l are excluded from the alphabet precisely because they are
    # visually ambiguous.
    with pytest.raises(AddError) as excinfo:
        decode_base58btc("1" + bad)
    assert excinfo.value.code == "ENCODING_INVALID"


# ---------------------------------------------------------------------------
# §4.2 base64url
# ---------------------------------------------------------------------------
BASE64 = load("base64url.json")["vectors"]


@pytest.mark.parametrize("vector", BASE64, ids=ids(BASE64))
def test_base64url_roundtrip(vector: dict[str, Any]) -> None:
    raw = bytes.fromhex(vector["hex"])
    assert encode_base64url(raw) == vector["encoded"]
    assert decode_base64url(vector["encoded"]) == raw


def test_base64url_never_emits_padding() -> None:
    for length in range(32):
        assert "=" not in encode_base64url(b"\x00" * length)


@pytest.mark.parametrize("bad", ["Zm9vYg==", "Z", "ab+d", "ab/d"])
def test_base64url_rejects_invalid_input(bad: str) -> None:
    with pytest.raises(AddError) as excinfo:
        decode_base64url(bad)
    assert excinfo.value.code == "ENCODING_INVALID"


# ---------------------------------------------------------------------------
# §4.3 multibase
# ---------------------------------------------------------------------------
def test_multibase_defaults_to_base64url() -> None:
    assert encode_multibase(bytes.fromhex("666f6f")) == "uZm9v"


@pytest.mark.parametrize("prefix", ["u", "z"])
def test_multibase_roundtrip(prefix: str) -> None:
    raw = bytes.fromhex("00ff10abcdef")
    assert decode_multibase(encode_multibase(raw, prefix)) == raw


@pytest.mark.parametrize("bad", ["bZm9v", ""])
def test_multibase_rejects_other_prefixes(bad: str) -> None:
    with pytest.raises(AddError) as excinfo:
        decode_multibase(bad)
    assert excinfo.value.code == "ENCODING_INVALID"


# ---------------------------------------------------------------------------
# §6.1 JCS canonicalization
# ---------------------------------------------------------------------------
JCS = load("jcs.json")["vectors"]


@pytest.mark.parametrize("vector", JCS, ids=ids(JCS))
def test_jcs_canonicalization(vector: dict[str, Any]) -> None:
    assert canonicalize(vector["value"]) == vector["canonical"]


def test_jcs_is_stable_across_insertion_order() -> None:
    a = {"z": 1, "m": {"b": 2, "a": 3}, "a": [4, 5]}
    b = {"a": [4, 5], "z": 1, "m": {"a": 3, "b": 2}}
    assert canonicalize(a) == canonicalize(b)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_jcs_rejects_non_finite_numbers(value: float) -> None:
    # json.dumps would emit NaN/Infinity, and JSON.stringify would emit null;
    # either would let two distinct payloads collapse onto one signature.
    with pytest.raises(AddError) as excinfo:
        canonicalize({"v": value})
    assert excinfo.value.code == "CANONICALIZATION_FAILED"


def test_jcs_rejects_circular_references() -> None:
    cyclic: dict[str, Any] = {}
    cyclic["self"] = cyclic
    with pytest.raises(AddError) as excinfo:
        canonicalize(cyclic)
    assert excinfo.value.code == "CANONICALIZATION_FAILED"


@pytest.mark.parametrize("value", [b"bytes", {1, 2}, object(), 1 + 2j])
def test_jcs_rejects_types_without_json_representation(value: Any) -> None:
    with pytest.raises(AddError) as excinfo:
        canonicalize({"v": value})
    assert excinfo.value.code == "CANONICALIZATION_FAILED"


def test_jcs_rejects_non_string_keys() -> None:
    with pytest.raises(AddError) as excinfo:
        canonicalize({1: "a"})
    assert excinfo.value.code == "CANONICALIZATION_FAILED"


def test_python_int_and_float_canonicalize_identically() -> None:
    # Every JSON number is an IEEE-754 double under RFC 8785, so Python's
    # int/float distinction must not leak into the signed bytes.
    assert canonicalize(1) == canonicalize(1.0) == "1"
    assert canonicalize(10**20) == canonicalize(1e20) == "100000000000000000000"


# ---------------------------------------------------------------------------
# §3 did:key
# ---------------------------------------------------------------------------
DID = load("did-key.json")
DID_VALID = DID["vectors"]
DID_INVALID = DID["invalid"]


@pytest.mark.parametrize("vector", DID_VALID, ids=ids(DID_VALID))
def test_did_key_roundtrip(vector: dict[str, Any]) -> None:
    public_key = bytes.fromhex(vector["publicKeyHex"])
    assert public_key_to_did_key(public_key) == vector["did"]
    assert did_key_to_public_key(vector["did"]) == public_key
    assert is_did_key(vector["did"])


@pytest.mark.parametrize("vector", DID_INVALID, ids=ids(DID_INVALID))
def test_did_key_rejects_invalid(vector: dict[str, Any]) -> None:
    with pytest.raises(AddError) as excinfo:
        did_key_to_public_key(vector["did"])
    assert excinfo.value.code == vector["expectedError"]
    assert not is_did_key(vector["did"])


def test_did_key_strips_verification_method_fragment() -> None:
    vector = DID_VALID[0]
    did = vector["did"]
    fragment = did[len("did:key:") :]
    assert did_key_to_public_key(f"{did}#{fragment}") == bytes.fromhex(vector["publicKeyHex"])


@pytest.mark.parametrize("length", [31, 33, 0])
def test_did_key_rejects_wrong_key_length(length: int) -> None:
    with pytest.raises(AddError) as excinfo:
        public_key_to_did_key(b"\x00" * length)
    assert excinfo.value.code == "KEY_INVALID"


# ---------------------------------------------------------------------------
# §5-§7 signed envelopes
# ---------------------------------------------------------------------------
ENVELOPES = load("envelope.json")["vectors"]


@pytest.mark.parametrize("vector", ENVELOPES, ids=ids(ENVELOPES))
def test_envelope_signing_input(vector: dict[str, Any]) -> None:
    unsigned = vector["unsigned"]
    expected = vector["expected"]
    assert canonicalize(unsigned) == expected["canonical"]
    assert envelope_signing_input(unsigned).hex() == expected["signingInputHex"]
    assert envelope_signing_input(unsigned).decode("utf-8") == expected["signingInputUtf8"]


@pytest.mark.parametrize("vector", ENVELOPES, ids=ids(ENVELOPES))
def test_envelope_digest(vector: dict[str, Any]) -> None:
    assert envelope_digest(vector["unsigned"]) == vector["expected"]["digest"]


@pytest.mark.parametrize("vector", ENVELOPES, ids=ids(ENVELOPES))
def test_envelope_signature_reproduces(vector: dict[str, Any]) -> None:
    unsigned = vector["unsigned"]
    signer = create_signer(key_pair_from_secret_key(bytes.fromhex(vector["secretKeyHex"])))
    signed = sign_envelope(signer, unsigned["typ"], unsigned["payload"], iat=unsigned["iat"])
    assert signed == vector["expected"]["signed"]


@pytest.mark.parametrize("vector", ENVELOPES, ids=ids(ENVELOPES))
def test_envelope_verifies(vector: dict[str, Any]) -> None:
    result = verify_envelope(vector["expected"]["signed"], now=vector["unsigned"]["iat"] + 10)
    assert result.issuer == vector["unsigned"]["iss"]
    assert result.payload == vector["unsigned"]["payload"]


def test_issuer_is_derived_from_the_signing_key() -> None:
    key_pair = key_pair_from_secret_key(bytes.fromhex(ENVELOPES[0]["secretKeyHex"]))
    signed = sign_envelope(create_signer(key_pair), "com.example/t", {"a": 1})
    assert signed["iss"] == key_pair.did


# ---------------------------------------------------------------------------
# §7 verification rejects invalid envelopes
# ---------------------------------------------------------------------------
INVALID = load("envelope-invalid.json")
INVALID_VECTORS = INVALID["vectors"]
VERIFY_AT = INVALID["verifyAtUnixSeconds"]


@pytest.mark.parametrize("vector", INVALID_VECTORS, ids=ids(INVALID_VECTORS))
def test_verification_rejects_invalid_envelopes(vector: dict[str, Any]) -> None:
    with pytest.raises(AddError) as excinfo:
        verify_envelope(vector["envelope"], now=VERIFY_AT)
    assert excinfo.value.code == vector["expectedError"]


# ---------------------------------------------------------------------------
# §7 freshness and caller expectations
# ---------------------------------------------------------------------------
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
IAT = 1750000000


def _signed() -> dict[str, Any]:
    signer = create_signer(key_pair_from_secret_key(SEED))
    return sign_envelope(signer, "add/delegation", {"ok": True}, iat=IAT)


def test_accepts_envelope_inside_default_clock_skew() -> None:
    verify_envelope(_signed(), now=IAT + 30)


def test_rejects_envelope_issued_beyond_clock_skew() -> None:
    with pytest.raises(AddError) as excinfo:
        verify_envelope(_signed(), now=IAT - 120)
    assert excinfo.value.code == "CLOCK_SKEW"


def test_rejects_envelope_older_than_max_age() -> None:
    with pytest.raises(AddError) as excinfo:
        verify_envelope(_signed(), now=IAT + 500, max_age_seconds=300)
    assert excinfo.value.code == "CLOCK_SKEW"


def test_enforces_expected_type() -> None:
    with pytest.raises(AddError) as excinfo:
        verify_envelope(_signed(), now=IAT, expected_type="add/receipt")
    assert excinfo.value.code == "ENVELOPE_TYPE_MISMATCH"


def test_enforces_expected_issuer() -> None:
    with pytest.raises(AddError) as excinfo:
        verify_envelope(_signed(), now=IAT, expected_issuer="did:key:z6MkOther")
    assert excinfo.value.code == "ISSUER_MISMATCH"
