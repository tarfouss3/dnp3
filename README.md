# dnp3

Tools for working with the [DNP3](https://www.dnp.org/) protocol, built
alongside an ICS/OT security study.

DNP3 is the SCADA protocol used across electric, water, and other utilities to
link a control centre (the master) with remote sites (the outstations). It has
no authentication of its own, so the same messages that read a tank level or
start a pump can be sent by anyone who can reach the outstation.

## Contents

| Path | What it is |
| ---- | ---------- |
| [`nmap/`](nmap/) | An Nmap NSE script that finds a DNP3 outstation and reports its address. See [`nmap/README.md`](nmap/README.md). |

## Planned

A GUI master tool for DNP3, so an operator can enter a host, port, and address,
poll an outstation, watch its points and events, and send commands without
writing Python.
