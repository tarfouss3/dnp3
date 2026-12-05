import asyncio
import socket

import pytest

from dnp3_master.discovery import ALL_PORTS, local_networks, parse_ports, parse_targets, probe_dnp3


def test_subnet_leaves_out_network_and_broadcast():
    assert parse_targets("192.0.2.0/30") == ["192.0.2.1", "192.0.2.2"]
    assert parse_targets("192.0.2.4/31") == ["192.0.2.4", "192.0.2.5"]
    assert parse_targets("192.0.2.9/32") == ["192.0.2.9"]
    assert len(parse_targets("192.0.2.77/24")) == 254


def test_ranges_and_lists():
    assert parse_targets("192.0.2.250-252") == ["192.0.2.250", "192.0.2.251", "192.0.2.252"]
    assert parse_targets("192.0.2.1-192.0.2.3") == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    assert parse_targets("192.0.2.5, 192.0.2.5 ; 192.0.2.6") == ["192.0.2.5", "192.0.2.6"]
    assert parse_targets("127.0.0.1") == ["127.0.0.1"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "Enter a subnet"),
        ("10.0.0.0/8", "more than"),
        ("192.0.2.9-192.0.2.1", "ends before it starts"),
        ("192.0.2.0/33", "not a valid subnet"),
        ("2001:db8::/120", "Only IPv4"),
        ("999.1.1.1-5", "not a valid address range"),
        ("bad..name", "could not be resolved"),
    ],
)
def test_bad_targets_are_refused_with_a_reason(text, message):
    with pytest.raises(ValueError, match=message):
        parse_targets(text)


def test_host_limit():
    assert len(parse_targets("192.0.2.0/24", limit=254)) == 254
    with pytest.raises(ValueError, match="more than 100 hosts"):
        parse_targets("192.0.2.0/24", limit=100)


def test_ports():
    assert parse_ports("20000") == [20000]
    assert parse_ports("20010-20012, 20000, 20011") == [20000, 20010, 20011, 20012]
    assert len(parse_ports(ALL_PORTS)) == 65535


@pytest.mark.parametrize("text", ["", "0", "70000", "20-10", "http", "1-"])
def test_bad_ports_are_refused(text):
    with pytest.raises(ValueError):
        parse_ports(text)


def test_local_networks_start_with_this_machine_and_do_not_repeat():
    networks = local_networks()
    assert networks[0][1] == "127.0.0.1"
    values = [value for _, value in networks]
    assert len(values) == len(set(values))
    for value in values:
        assert parse_targets(value, limit=10**9)


def test_find_address_on_a_closed_port_reads_plainly():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    result = asyncio.run(probe_dnp3("127.0.0.1", port, 1, 0, 3))
    assert result.address is None
    assert result.detail == f"Could not connect to 127.0.0.1:{port}: connection refused."


def test_a_frame_that_is_not_a_link_status_is_not_credited_to_the_sweep():
    from dnp3_master.decode import build_link_frame

    unsolicited = build_link_frame(0x44, 1, 10, bytes([0xC0, 0xF0, 0x82, 0x00, 0x00]))

    async def run():
        async def chatty(reader, writer):
            await asyncio.sleep(1.8)
            writer.write(unsolicited)
            await writer.drain()
            await reader.read()

        server = await asyncio.start_server(chatty, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            return await probe_dnp3("127.0.0.1", port, 1, 0, 2000)

    result = asyncio.run(run())
    assert result.address == 10
    assert result.method == "frame sent while sweeping"
    assert "did not answer Request Link Status" in result.detail
    assert "UNSOLICITED_RESPONSE" in result.detail or "UNSOLICITED RESPONSE" in result.detail

