# dnp3

Tools for working with the DNP3 protocol, built alongside an ICS/OT security study.

## Contents

### `nmap/dnp3-info.nse`

An Nmap NSE script that detects a DNP3 outstation and reports its link-layer
source address, which is the outstation's DNP3 address.

Digital Bond's original `dnp3-info.nse` relies on the `bin` library that Nmap
removed in version 7.80, so it no longer loads on current Nmap. This is a clean
rewrite using modern Lua (`string.pack`/`string.unpack` and native bitwise
operators) with a correct DNP3 CRC.

The script opens a TCP connection and reads the frame the outstation sends.
Many outstations send an unsolicited response as soon as a master connects. If
none arrives, the script sends a `Request Link Status` frame and reads the
reply. A valid DNP3 frame begins with the bytes `05 64`, and the source field
of that frame is the outstation's address.

#### Install

```
sudo cp nmap/dnp3-info.nse /usr/share/nmap/scripts/
sudo nmap --script-updatedb
```

#### Usage

```
nmap --script dnp3-info -p 20000 <host>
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
