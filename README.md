# dnp3

Tools for working with the [DNP3](https://www.dnp.org/) protocol, built
alongside an ICS/OT security study.

DNP3 is the SCADA protocol used across electric, water, and other utilities to
link a control centre (the master) with remote sites (the outstations). Most
sites run it without authentication, so the same messages that read a tank
level or start a pump can be sent by anyone who can reach the outstation.

[![A one minute tour of dnp3-master](dnp3-master/docs/demo.gif)](dnp3-master/docs/demo.mp4)

## Contents

| Path | What it is |
| ---- | ---------- |
| [`nmap/`](nmap/) | An Nmap NSE script that finds a DNP3 outstation and reports its address. See [`nmap/README.md`](nmap/README.md). |
| [`dnp3-master/`](dnp3-master/) | A desktop GUI DNP3 master. Enter a host, port, and address, poll an outstation, watch its points and events, send commands, and read every frame decoded field by field, without writing Python. See [`dnp3-master/README.md`](dnp3-master/README.md). |

## License

MIT, see [`LICENSE`](LICENSE). The Nmap script keeps the license line that
Nmap scripts use, "Same as Nmap".
