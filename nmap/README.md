# dnp3-info.nse

An Nmap NSE script that detects a DNP3 outstation and reports its link-layer
source address, which is the outstation's DNP3 address.

## Why this exists

Reaching a DNP3 outstation over TCP is not enough to talk to it. Every DNP3
frame carries a destination address, and the outstation drops any request whose
destination is not its own address. So before a master can poll or command it,
the outstation's address has to be found. This script finds it.

Older DNP3 info scripts rely on the `bin` library that Nmap removed in version
7.80, so they no longer load on current Nmap. This one is written in modern Lua
(`string.pack`/`string.unpack` and native bitwise operators) with a correct
DNP3 CRC.

## How it finds the address

A valid DNP3 frame begins with the bytes `05 64`, and its source field is the
address of the device that sent it. The script gets a frame in one of two ways:

1. **Reading what the outstation sends on connect.** Most DNP3-over-TCP
   outstations send an unsolicited response as soon as a master connects. Its
   source field is the address, so no further probing is needed. This is tried
   first.

2. **Sweeping Request Link Status frames.** If nothing valid arrives, the
   script sends a `Request Link Status` (a data-link "are you there?" query that
   reads no points and operates nothing) to each address in a range. A silent
   outstation replies with a Link Status frame only when the destination
   matches its own address, and that reply's source field is the address.

## Install

```
sudo cp dnp3-info.nse /usr/share/nmap/scripts/
sudo nmap --script-updatedb
```

## Usage

On the registered DNP3 port:

```
nmap --script dnp3-info -p 20000 <host>
```

An outstation is often on a nonstandard port. Point the script at that port and
it still runs:

```
nmap --script dnp3-info -p <port> <host>
```

The sweep covers addresses 0 to 255 by default. A DNP3 address is a 16-bit
number from 0 to 65519 (`0xFFF0`-`0xFFFF` are reserved), so raise the range for
a silent outstation that uses a higher address:

```
nmap --script dnp3-info --script-args dnp3-info.max=1300 -p <port> <host>
```

A wide sweep is noisy and can stress fragile serial or radio links, so keep the
range tight against production equipment.

## Output

```
PORT      STATE SERVICE
20000/tcp open  dnp3
| dnp3-info:
|   Source Address: 10
|   Destination Address: 1
|   Direction: outstation to master
|_  Link Function: Unconfirmed User Data (4)
```

| Field | Meaning |
| ----- | ------- |
| Source Address | The outstation's DNP3 address, the value the script is looking for. |
| Destination Address | The address the frame was sent to (the master). |
| Direction | From the control byte's DIR bit: master to outstation, or outstation to master. |
| Link Function | The data-link function of the frame, such as Unconfirmed User Data or Link Status. |

## Requirements

Tested on Nmap 7.991. Needs an Nmap with Lua 5.3 or later, which is any release
from 7.80 onward.
