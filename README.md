# dnp3

Tools for working with the DNP3 protocol, built alongside an ICS/OT security study.

## Contents

### `nmap/dnp3-info.nse`

An Nmap NSE script that detects a DNP3 outstation and reports its link-layer
source address, which is the outstation's DNP3 address.

Older DNP3 info scripts rely on the `bin` library that Nmap removed in version
7.80, so they no longer load on current Nmap. This one uses modern Lua
(`string.pack`/`string.unpack` and native bitwise operators) with a correct
DNP3 CRC, and sweeps link addresses to find the outstation.

The script first reads any frame the outstation sends on connect, since many
outstations send an unsolicited response as soon as a master connects. If
nothing valid arrives, it sweeps a `Request Link Status` frame across a range
of destination addresses and reads the replies. A valid DNP3 frame begins with
the bytes `05 64`, and the source field of that frame is the outstation's
address.

#### Install

```
sudo cp nmap/dnp3-info.nse /usr/share/nmap/scripts/
sudo nmap --script-updatedb
```

#### Usage

```
nmap --script dnp3-info -p 20000 <host>
```

The outstation is often on a nonstandard port. Point the script at that port
and it still runs:

```
nmap --script dnp3-info -p <port> <host>
```

The sweep covers addresses 0-255 by default. Raise it for an outstation that
stays quiet and uses a higher address:

```
nmap --script dnp3-info --script-args dnp3-info.max=1300 -p <port> <host>
```

#### Example output

```
PORT      STATE SERVICE
20000/tcp open  dnp3
| dnp3-info:
|   Source Address: 10
|   Destination Address: 1
|   Direction: outstation to master
|_  Link Function: Unconfirmed User Data (4)
```

Tested on Nmap 7.991.

## Planned

A GUI master tool for DNP3, so an operator can enter a host, port, and address,
poll an outstation, watch its points and events, and send commands without
writing Python.
