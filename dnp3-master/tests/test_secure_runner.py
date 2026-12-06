import asyncio

from dnp3.master import DefaultSOEHandler, Master, MasterConfig, MasterTcpRunner

from dnp3_master import secauth
from dnp3_master.engine import SecureRunner, _Raw

READ = bytes.fromhex("c4013c02063c03063c04063c0106")
CONFIRM = bytes.fromhex("c300")
UNSOLICITED_CONFIRM = bytes.fromhex("d300")


def challenge(control, sequence=9):
    data = sequence.to_bytes(4, "little") + bytes.fromhex("0000" "04" "01" "a1a2a3a4")
    return bytes([control, 0x83, 0x00, 0x00, 120, 1, 0x5B, 1]) + len(data).to_bytes(2, "little") + data


def runner_with_keys(monkeypatch):
    wire = []

    async def send(self, request, *, deadline=None):
        wire.append(request.to_bytes())

    monkeypatch.setattr(MasterTcpRunner, "send", send)
    master = Master(handler=DefaultSOEHandler(), config=MasterConfig(address=1, outstation_address=10))
    runner = SecureRunner(master=master, auth_user=1, update_key=bytes(16))
    runner.keys = secauth.new_session_keys()
    return runner, wire


def reply_mac(reply):
    return secauth.first_object(reply, 2)[1][6:]


def test_a_late_challenge_to_a_confirm_is_answered_over_the_confirm(monkeypatch):
    runner, wire = runner_with_keys(monkeypatch)

    async def scenario():
        await runner.send(_Raw(CONFIRM))
        await runner.send(_Raw(READ))
        await runner._answer(challenge(0xC3), 0.0)

    asyncio.run(scenario())
    asked = challenge(0xC3)
    assert reply_mac(wire[-1]) == secauth.mac(4, runner.keys.control, asked, CONFIRM)
    assert reply_mac(wire[-1]) != secauth.mac(4, runner.keys.control, asked, READ)
    assert runner.confirms_challenged is True


def test_unsolicited_and_solicited_with_the_same_sequence_are_kept_apart(monkeypatch):
    runner, wire = runner_with_keys(monkeypatch)

    async def scenario():
        await runner.send(_Raw(CONFIRM))
        await runner.send(_Raw(UNSOLICITED_CONFIRM))
        await runner._answer(challenge(0xD3), 0.0)
        await runner._answer(challenge(0xC3), 0.0)

    asyncio.run(scenario())
    assert reply_mac(wire[-2]) == secauth.mac(4, runner.keys.control, challenge(0xD3), UNSOLICITED_CONFIRM)
    assert reply_mac(wire[-1]) == secauth.mac(4, runner.keys.control, challenge(0xC3), CONFIRM)
    assert wire[-2][0] & 0x10 == 0


def test_a_challenge_for_a_message_that_was_not_sent_is_ignored(monkeypatch):
    runner, wire = runner_with_keys(monkeypatch)

    async def scenario():
        await runner.send(_Raw(READ))
        await runner._answer(challenge(0xC7), 0.0)

    asyncio.run(scenario())
    assert wire == [READ]


def test_a_message_is_answered_once(monkeypatch):
    runner, wire = runner_with_keys(monkeypatch)

    async def scenario():
        await runner.send(_Raw(READ))
        await runner._answer(challenge(0xC4), 0.0)
        await runner._answer(challenge(0xC4), 0.0)

    asyncio.run(scenario())
    assert len(wire) == 2 and runner.replies == 1
