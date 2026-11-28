"""AEGIS_TRUSTED_PROXY_CIDRS parsing (SR-41): strict, fail closed, never echoes the value."""

import ipaddress

import pytest
from aegissoc.core.config import Settings
from conftest import settings_with
from pydantic import ValidationError

MARK = "SYNTHMARK-cidr"


@pytest.mark.req("SR-41")
@pytest.mark.parametrize(
    ("raw", "count"),
    [
        ("", 0),
        ("10.0.0.0/8", 1),
        ("10.0.0.5", 1),  # bare address is a /32
        (" 10.0.0.0/8 , 172.16.0.0/12 ,fd00::/8", 3),
        ("2001:db8::1", 1),
        ("10.0.0.0/8,10.0.0.0/8", 2),  # duplicates are harmless
    ],
)
def test_valid_values(raw: str, count: int) -> None:
    assert len(settings_with(raw).trusted_proxy_networks) == count


@pytest.mark.req("SR-41")
@pytest.mark.parametrize(
    "raw",
    [
        "0.0.0.0/0",
        "::/0",
        "10.0.0.0/8,0.0.0.0/0",
        "10.0.0.1/8",  # host bits set
        "10.0.0.0/33",
        "10.0.0.0/",
        "10.0.0.0/8,",
        ",10.0.0.0/8",
        "10.0.0.0/8,,172.16.0.0/12",
        "10.0.0.0/8;172.16.0.0/12",
        "10.0.0.0/8 172.16.0.0/12",
        "10.0.0.0/255.0.0.0x",
        "::ffff:10.0.0.0/104",
        "::ffff:0:0/96",
        "localhost",
        "any",
        "*",
        "0",
        "10.0.0.0/-1",
        "١٠.٠.٠.٠/8",
    ],
)
def test_invalid_values_are_refused(raw: str) -> None:
    with pytest.raises(ValidationError):
        settings_with(raw)


@pytest.mark.req("SR-41")
@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    "raw", [f"{MARK}", f"10.0.0.0/8,{MARK}", f"{MARK}/8", f"10.0.0.1/8 {MARK}"]
)
def test_error_never_echoes_the_submitted_value(raw: str) -> None:
    with pytest.raises(ValidationError) as ei:
        settings_with(raw)
    assert MARK not in str(ei.value)
    assert MARK not in repr(ei.value.errors(include_input=False))


@pytest.mark.req("SR-41")
def test_environment_variable_is_read_and_default_trusts_nobody(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AEGIS_ENV", "ci")
    monkeypatch.delenv("AEGIS_TRUSTED_PROXY_CIDRS", raising=False)
    assert Settings().trusted_proxy_networks == ()  # type: ignore[call-arg]
    monkeypatch.setenv("AEGIS_TRUSTED_PROXY_CIDRS", "172.30.0.0/24")
    nets = Settings().trusted_proxy_networks  # type: ignore[call-arg]
    assert nets == (ipaddress.ip_network("172.30.0.0/24"),)


@pytest.mark.req("SR-41")
def test_private_attribute_cannot_be_set_through_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AEGIS_ENV", "ci")
    monkeypatch.setenv("AEGIS__TRUSTED_PROXY_NETWORKS", "0.0.0.0/0")
    monkeypatch.setenv("AEGIS_TRUSTED_PROXY_NETWORKS", "0.0.0.0/0")
    assert Settings().trusted_proxy_networks == ()  # type: ignore[call-arg]


@pytest.mark.req("SR-41")
def test_wide_but_not_zero_prefix_is_accepted_documented_limit() -> None:
    # Observation, not a defect: only /0 is refused; an operator can still trust half of IPv4.
    assert len(settings_with("0.0.0.0/1").trusted_proxy_networks) == 1


@pytest.mark.req("SR-41")
def test_zone_id_in_a_cidr_is_accepted_and_ignored_by_matching_QA_S1T09_001() -> None:
    """QA-S1T09-001 (S4): ``ip_network`` accepts a scope id; matching ignores it.

    Harmless (it trusts exactly the addresses the same CIDR without a zone would) but the
    parser's docstring promises strictness. Flips to a failure if the parser starts refusing it.
    """
    import ipaddress

    from aegissoc.core.trusted_proxy import _parse_ip

    nets = settings_with("fe80::%eth0/64").trusted_proxy_networks
    assert len(nets) == 1
    peer = _parse_ip("fe80::5")
    assert peer is not None and peer in nets[0]
    assert ipaddress.ip_address("fe80::5") in nets[0]
