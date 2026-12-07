# dnp3-master

A desktop GUI DNP3 master for Linux. Enter a host, a port and two addresses,
then poll an outstation, watch its points and events, send commands, and read
every frame decoded field by field.

[![A one minute tour of dnp3-master](https://raw.githubusercontent.com/tarfouss3/dnp3/main/dnp3-master/docs/demo.gif)](https://github.com/tarfouss3/dnp3/blob/main/dnp3-master/docs/demo.mp4)

A one minute tour, recorded from the tool against two test outstations. Click
it for the full size video.

![dnp3-master](https://raw.githubusercontent.com/tarfouss3/dnp3/main/dnp3-master/docs/dnp3-master.png)

It does for DNP3 what `opcua-client` does for OPC UA: it replaces a page of
Python with a window, so the protocol itself is what you look at.

## Features

- **Discover.** Scans a subnet for DNP3 outstations when you do not know the
  host or the port, and reports the address of each one it finds.
- **Connection bar.** Host, port (default 20000), master address (default 1)
  and outstation address (default 10).
- **Find Address.** Finds the outstation address on one host and port.
- **Points view.** Binary Inputs, Binary Output Status, Counters, Analog Inputs
  and Analog Output Status, with decoded flags. Each point shows the object it
  arrived in, whether that was a static value or an event, which poll delivered
  it, and its event class once that is known. Values update live and flash when
  they change.
- **Polling.** Integrity Poll (Class 0, 1, 2, 3), Event Poll (Class 1, 2, 3), a
  poll of any single class, auto poll on an interval, enable or disable
  unsolicited responses, and Clear Restart.
- **Event log.** Every event and every unsolicited response.
- **Commands.** CROB latch and pulse on a binary output, with an optional trip
  or close code, or a setpoint on an analog output as a 16-bit integer, 32-bit
  integer, float or double, with SELECT then OPERATE or DIRECT OPERATE. The
  status the outstation returns (SUCCESS, NO_SELECT, NOT_SUPPORTED, ...) is
  shown.
- **Frame view.** The hex of every request and response, decoded down to the
  single object. Select a field and its bytes light up in the hex.
- **Secure Authentication.** With the user number and update key of the
  outstation it sets up session keys and answers the challenges (SAv5). Every
  authentication message is decoded in the frame view. See
  [Secure Authentication](#secure-authentication).

## Install

Python 3.11 or newer.

```console
$ pipx install dnp3-master
$ dnp3-master
```

Or from the source:

```console
$ git clone https://github.com/tarfouss3/dnp3
$ cd dnp3/dnp3-master
$ pipx install .
```

`pip3 install dnp3-master` and `uv tool install dnp3-master` work as well.
Kali and other distributions that block a plain `pip install` work with `pipx`.
If the window does not open and Qt complains about the `xcb` platform plugin,
install its one missing library:

```console
$ sudo apt install libxcb-cursor0
```

The fields can be filled from the command line:

```console
$ dnp3-master --host 192.0.2.10 --port 20000 --master 1 --outstation 10
```

## Using it

### Discover

Press **Discover** when you do not know where the outstation is.

- **Scan.** Pick one of your own subnets from the list, or type a subnet
  (`192.0.2.0/24`), a range (`192.0.2.10-50`), a host, or several separated by
  commas.
- **Ports.** The default port 20000, ports and ranges of your choice, or all
  65535.
- **Addresses to try on a silent port.** The range of outstation addresses to
  ask when an open port sends nothing on its own.

![Discover](https://raw.githubusercontent.com/tarfouss3/dnp3/main/dnp3-master/docs/discover.png)

Every open port gets the same check as Find Address, so a result is a
confirmed DNP3 outstation with its address, not just an open port. A port that
is open but gives no DNP3 answer is listed in grey. Select a result and press
**Use Selected** to fill the connection bar.

When you scan all ports on more than a few hosts, the scan first finds the
hosts that are up and only scans those.

A scan connects to every open port it finds. Many outstations accept one master
at a time, so a scan can disconnect a master that is already talking to them.

### Connect

Fill in the connection bar and press **Connect**. With *Integrity poll on
connect* ticked, the points appear straight away.

The lamp next to the button is amber while only the TCP connection is up, and
turns green when the first DNP3 frame from the outstation arrives. A port that
accepts the connection but never speaks DNP3 stays amber.

If the outstation address is wrong, the outstation still talks but the master
ignores it. dnp3-master notices the mismatch and tells you which address the
replies are coming from.

If the port belongs to something that is not DNP3, the message says how many
bytes came back that are not DNP3, so you know to look at another port.

An outstation sets the `DEVICE_RESTART` indication when it starts and keeps it
set until a master clears it. **Clear Restart** sends that WRITE, to bit 7 of
the internal indications (`g80v1`).

When the outstation answers a request with `NO_FUNC_CODE_SUPPORT`,
`OBJECT_UNKNOWN` or `PARAMETER_ERROR`, it has refused it. dnp3-master says so,
so that, for example, Enable Unsolicited on an outstation that does not allow
it is not mistaken for a success.

An idle outstation checks the link with a Request Link Status. dnp3-master
answers it with Link Status, and both frames show in the frame view.

### Find Address

Press **Find Address** before connecting.

1. It reads the frame many outstations send as soon as a master connects. The
   source field of that frame is the outstation address.
2. If nothing arrives, it sends Request Link Status to every address in the
   range and waits for the one that answers.

![Find Address](https://raw.githubusercontent.com/tarfouss3/dnp3/main/dnp3-master/docs/find-address.png)

While a search runs the button reads **Stop**. Closing the dialog stops the
search as well, and Connect stays disabled until it has ended.

The whole search is visible in the frame view: every Request Link Status that
went out, and the one Link Status that came back.

![Find Address in the frame view](https://raw.githubusercontent.com/tarfouss3/dnp3/main/dnp3-master/docs/find-address-frames.png)

### Points

Each row shows the latest value of a point and how it got here:

- **Object** is the object that carried the value, such as `g30v1 static` or
  `g32v1 event`. A static object is the current value (Class 0 data). An event
  object is a recorded change (Class 1, 2 or 3 data).
- **From** is what delivered it: a poll, or an unsolicited response.
- **Class** is the event class of the point. A response does not say which
  class an event belongs to, so the column fills in when an event for that
  point arrives in a poll of a single class. Use **Class Poll** for that.

An Integrity Poll returns the stored events first and the static values after
them, so afterwards every point shows a static object. With unsolicited
responses enabled, a point that changes shows an event object from
`Unsolicited`, and the points that did not change keep what they had.

### Frame view

Every frame that crosses the wire is listed with its direction, addresses and a
one line summary. Select one to decode it:

- **Data Link Layer.** Start bytes `05 64`, length, control byte (DIR, PRM,
  FCB, FCV, function), destination, source, and the CRC of the header and of
  every 16 byte block.
- **Transport Layer.** FIN, FIR and sequence.
- **Application Layer.** Control byte (FIR, FIN, CON, UNS, sequence), function
  code, the sixteen IIN bits, then each object header (group, variation,
  qualifier, range) and each object inside it.

Select any field and the bytes it came from are highlighted in the hex. CRC
bytes are dimmed, which shows how DNP3 places one in the middle of the data
every 16 bytes. A response that spans several transport segments is reassembled
and decoded on its last frame.

### Commands

Select a Binary Output Status or Analog Output Status row and the command panel
picks up its index. Choose the operation and the mode, then press **Send
Command**.

![Command status](https://raw.githubusercontent.com/tarfouss3/dnp3/main/dnp3-master/docs/command-status.png)

The result line shows the status of each step. The same status is in the frame
view, in the last byte of the object the outstation echoes back.

A setpoint is sent in the data type you choose. A value with a fraction is
refused for an integer type instead of being rounded, so what you typed is what
the outstation receives.

A latch sets the output and leaves it there. A pulse holds it for a time and
then lets it go back, and the outstation does the timing itself. For a pulse
the panel shows **On time**, **Off time** and **Count**. Pulse On is filled in
with an on time of 1000 ms and Pulse Off with an off time of 1000 ms, once.
**Trip or close** sets the trip close code of the control block, which breaker
style outputs use together with a pulse.

SELECT and OPERATE are sent back to back. An auto poll that falls due in
between waits until the pair is done, because an outstation drops a select as
soon as it receives any other request.

### Events

The Events tab lists every event with the time it arrived, where it came from
(an unsolicited response or a poll), the point, the value, the flags and the
object it was carried in.

![Events](https://raw.githubusercontent.com/tarfouss3/dnp3/main/dnp3-master/docs/events.png)

A DNP3 response does not say which class an event belongs to, so the log shows
the source instead.

## Secure Authentication

DNP3 Secure Authentication lets an outstation challenge a request and refuse it
unless the master proves it holds a key. dnp3-master implements the master side
of version 5 (SAv5, IEEE 1815-2012) with a pre-shared update key.

To use it, press **Secure Auth** before you connect, tick **Use Secure
Authentication** and enter the user number and the update key that are
configured on the outstation. The key is 32 hex digits for AES-128 or 64 for
AES-256. It is kept in memory only and is never saved.

![Secure Authentication settings](https://raw.githubusercontent.com/tarfouss3/dnp3/main/dnp3-master/docs/secure-auth.png)

What happens then:

- On connect the master asks for the session key status, creates a control and
  a monitor session key, wraps them with the update key (AES key wrap, RFC
  3394) and sends the session key change. It checks that the outstation signs
  its answer with the new monitor key. The status bar then shows
  `Secure Auth: session keys set` with the key wrap and MAC algorithm in use.
- When the outstation challenges a request, the master answers with the MAC it
  asked for and the outstation carries the request out. Challenges to confirms
  are answered too. The master finishes one challenge before it sends anything
  else, because an outstation that waits for a reply discards other messages.
- The session keys are replaced every 10 minutes, and straight away when the
  outstation reports that authentication failed.
- Supported MAC algorithms: HMAC-SHA-1 truncated to 4, 8 or 10 octets and
  HMAC-SHA-256 truncated to 8 or 16 octets. The 4 octet one could not be
  tested, the test outstation does not offer it.

What you see when it goes wrong:

- A wrong update key or user number: `Secure Auth: no session keys` and the
  reason the outstation gave.
- A user that is authenticated but not allowed to do something: the command
  reports `NOT AUTHORIZED`.
- No key entered and the outstation challenges: the command reports
  `AUTHENTICATION REQUIRED` and a notice names the user number and MAC
  algorithm the outstation asked for.

Every authentication message is decoded in the frame view: the function codes
`AUTHENTICATE_REQ` and `AUTHENTICATE_RESP`, and the group 120 objects for the
challenge, reply, aggressive mode request, session key status request, session
key status, session key change, error and MAC. The remaining group 120 objects
are named and shown as bytes.

Not supported: aggressive mode, changing the update key over the link (group
120 variations 10 to 15), AES-GMAC, and challenging the outstation from the
master side. Version 2 (SAv2) is not tested.

How it was tested: against the Secure Authentication outstation of opendnp3
2.1.0-RC5, the last opendnp3 code that had SAv5. The unit tests replay two
exchanges recorded between that outstation and the opendnp3 master, and check
that dnp3-master produces the same bytes. The live tests run the tool against
the outstation with each MAC algorithm, AES-128 and AES-256, a wrong key, an
unknown user, a user without permission, and an outstation that challenges
every function code, including a one minute run with a poll every half second,
commands and unsolicited events at the same time. It has not been tested
against a commercial device.
`dev/secauth-reference` has the steps to build that outstation.

## Try it without an outstation

`dev/outstation.py` is a small test outstation with three points of each type,
two controllable outputs and two setpoints. Output 0 is a pump that takes a
latch, and analog input 2 is its speed, which follows setpoint 0. Output 1 is a
valve that takes a latch or a pulse. It needs the `yadnp3` package:

```console
$ python3 -m venv .venv
$ .venv/bin/pip install yadnp3
$ .venv/bin/python dev/outstation.py --port 20000 --address 10
```

Add `--no-unsolicited` to make it stay silent on connect, which is how to see
the Find Address sweep. Add `--verbose` to print every command it receives.

## Decoded objects

| Group | Object |
| ----- | ------ |
| 1, 2 | Binary Input, static and event |
| 3, 4 | Double-bit Binary Input, static and event |
| 10, 11 | Binary Output Status, static and event |
| 12 | Control Relay Output Block |
| 20, 21, 22, 23 | Counter and Frozen Counter, static and event |
| 30, 32 | Analog Input, static and event |
| 40, 42 | Analog Output Status, static and event |
| 41 | Analog Output command |
| 50, 51, 52 | Time and Date, common time of occurrence, time delay |
| 60 | Class data |
| 80 | Internal Indications |
| 110, 111 | Octet String, static and event |
| 120 | Secure Authentication, variations 1 to 7 and 9 |
| 121, 122 | Security Statistic, static and event |

An object that is not in the table is shown as undecoded bytes, never dropped.

## Notes

- Most outstations accept one master at a time. Connecting a second master
  usually closes the first one.
- DNP3 has no authentication of its own. A command sent from this tool does the
  same thing as one sent from the real control centre. Use it only on equipment
  you own or are allowed to test.
- Discover is a network scanner. Scan only networks you own or are allowed to
  test.
- TCP only for now.

## How it is built

- [dnp3py](https://pypi.org/project/dnp3py/) is the protocol engine: link
  reset, sequencing, confirms and polling. The command objects are built in
  `dnp3_master/commands.py`.
- Secure Authentication is in `dnp3_master/secauth.py`, which builds and checks
  the group 120 messages, and in the runner in `dnp3_master/engine.py`, which
  runs the key exchange and answers challenges.
- Every byte in both directions is copied from the TCP channel and decoded by
  `dnp3_master/decode.py`, which has no dependency on dnp3py. The points, the
  events, the command status and the frame view all come from that one decoder,
  so they always agree with the hex.
- The DNP3 work runs on a worker thread with its own asyncio loop. The window
  stays responsive.

## Development

```console
$ python3 -m venv .venv
$ .venv/bin/pip install -e ".[dev]"
$ .venv/bin/pytest
```

## License

MIT, see [`LICENSE`](https://github.com/tarfouss3/dnp3/blob/main/LICENSE).
