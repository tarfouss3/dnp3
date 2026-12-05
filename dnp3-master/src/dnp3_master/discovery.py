from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import subprocess
import time
from dataclasses import dataclass

from .decode import DecodedFrame, FrameDecoder, FrameSplitter, build_link_frame

DEFAULT_PORT = 20000
MAX_HOSTS = 65536
MAX_HOSTS_ALL_PORTS = 1024
CONNECT_TIMEOUT = 1.0
CONNECT_WORKERS = 200
PROBE_WORKERS = 4
ALIVE_PORTS = (20000, 22, 80, 443, 445, 502, 3389, 8080)
ALIVE_CHECK_ABOVE = 4
REQUEST_LINK_STATUS = 0xC9
SWEEP_BATCH = 32
ON_CONNECT_WAIT = 1.5
ALL_PORTS = "1-65535"


@dataclass(frozen=True)
class Probe:
    address: int | None
    method: str
    detail: str


@dataclass(frozen=True)
class Hit:
    host: str
    port: int
    address: int | None
    method: str
    detail: str

    @property
    def confirmed(self) -> bool:
        return self.address is not None


def failure_reason(exc: BaseException) -> str:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ConnectionRefusedError):
            return "connection refused"
        if isinstance(current, socket.gaierror):
            return "the host name could not be resolved"
        if isinstance(current, TimeoutError):
            return "no answer, the connection timed out"
        current = current.__cause__ or current.__context__
    text = str(exc)
    for needle, reason in (
        ("Errno 111", "connection refused"),
        ("Errno 113", "no route to the host"),
        ("Errno 101", "the network is unreachable"),
        ("Errno -2", "the host name could not be resolved"),
        ("Errno -3", "the host name could not be resolved"),
        ("timed out", "no answer, the connection timed out"),
    ):
        if needle in text:
            return reason
    return text or type(exc).__name__


def local_networks() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    try:
        output = subprocess.run(
            ["ip", "-j", "-4", "addr", "show"], capture_output=True, text=True, timeout=3, check=True
        ).stdout
        for interface in json.loads(output):
            for info in interface.get("addr_info", []):
                local, prefix = info.get("local"), info.get("prefixlen")
                if not local or prefix is None or local.startswith("127."):
                    continue
                network = ipaddress.ip_interface(f"{local}/{prefix}").network
                if all(value != str(network) for _, value in found):
                    found.append((f"{interface.get('ifname', '?')}  {network}", str(network)))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    if not found:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect(("192.0.2.1", 9))
                local = probe.getsockname()[0]
            network = ipaddress.ip_interface(f"{local}/24").network
            found.append((f"{network}", str(network)))
        except OSError:
            pass
    return [("This machine  127.0.0.1", "127.0.0.1"), *found]


def local_addresses() -> set[str]:
    found = {"127.0.0.1"}
    try:
        output = subprocess.run(
            ["ip", "-j", "-4", "addr", "show"], capture_output=True, text=True, timeout=3, check=True
        ).stdout
        for interface in json.loads(output):
            for info in interface.get("addr_info", []):
                if info.get("local"):
                    found.add(info["local"])
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return found


def parse_targets(text: str, limit: int = MAX_HOSTS) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value not in seen:
            seen.add(value)
            hosts.append(value)
            if len(hosts) > limit:
                raise ValueError(f"That is more than {limit} hosts. Narrow the target.")

    parts = [part.strip() for part in text.replace(";", ",").split(",") if part.strip()]
    if not parts:
        raise ValueError("Enter a subnet, a range or a host.")
    for part in parts:
        if "/" in part:
            try:
                network = ipaddress.ip_network(part, strict=False)
            except ValueError as exc:
                raise ValueError(f"{part} is not a valid subnet.") from exc
            if network.version != 4:
                raise ValueError("Only IPv4 subnets are supported.")
            if network.num_addresses > limit + 2:
                raise ValueError(f"{part} has more than {limit} hosts. Narrow the target.")
            members = network.hosts() if network.prefixlen < 31 else iter(network)
            for address in members:
                add(str(address))
        elif "-" in part and part.replace("-", "").replace(".", "").isdigit():
            first_text, last_text = (side.strip() for side in part.split("-", 1))
            try:
                first = ipaddress.IPv4Address(first_text)
                if "." in last_text:
                    last = ipaddress.IPv4Address(last_text)
                else:
                    last = ipaddress.IPv4Address(".".join([*first_text.split(".")[:3], last_text]))
            except ValueError as exc:
                raise ValueError(f"{part} is not a valid address range.") from exc
            if int(last) < int(first):
                raise ValueError(f"{part} ends before it starts.")
            if int(last) - int(first) + 1 > limit:
                raise ValueError(f"{part} has more than {limit} hosts. Narrow the target.")
            for value in range(int(first), int(last) + 1):
                add(str(ipaddress.IPv4Address(value)))
        else:
            try:
                address = str(ipaddress.IPv4Address(part))
            except ValueError:
                try:
                    address = socket.gethostbyname(part)
                except (OSError, UnicodeError) as exc:
                    raise ValueError(f"{part} is not an address and could not be resolved.") from exc
            add(address)
    return hosts


def parse_ports(text: str) -> list[int]:
    ports: set[int] = set()
    parts = [part.strip() for part in text.replace(";", ",").split(",") if part.strip()]
    if not parts:
        raise ValueError("Enter at least one port.")
    for part in parts:
        try:
            if "-" in part:
                first, last = (int(side) for side in part.split("-", 1))
            else:
                first = last = int(part)
        except ValueError as exc:
            raise ValueError(f"{part} is not a port or a port range.") from exc
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"{part} is outside the port range 1 to 65535.")
        ports.update(range(first, last + 1))
    return sorted(ports)


async def check_port(host: str, port: int, timeout: float = CONNECT_TIMEOUT) -> str:
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        await asyncio.wait_for(loop.sock_connect(sock, (host, port)), timeout=timeout)
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except (TimeoutError, OSError):
        return "silent"
    finally:
        sock.close()


async def probe_dnp3(
    host: str,
    port: int,
    master: int,
    low: int,
    high: int,
    on_frame=None,
    on_progress=None,
    connect_timeout: float = 5.0,
) -> Probe:
    def progress(text: str) -> None:
        if on_progress is not None:
            on_progress(text)

    def emit(frame: DecodedFrame) -> None:
        if on_frame is not None:
            on_frame(frame)

    loop = asyncio.get_running_loop()
    progress(f"Connecting to {host}:{port}")
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=connect_timeout)
    except (OSError, TimeoutError) as exc:
        return Probe(None, "", f"Could not connect to {host}:{port}: {failure_reason(exc)}.")
    splitter = FrameSplitter()
    rx = FrameDecoder()
    tx = FrameDecoder()

    closed = False

    def closed_result() -> Probe:
        if splitter.discarded:
            what = f"answered with {splitter.discarded} bytes that are not DNP3 and closed the connection"
        else:
            what = "closed the connection without sending a DNP3 frame"
        return Probe(None, "", f"The service on {host}:{port} {what}, so it is probably not a DNP3 outstation.")

    async def receive(timeout: float) -> list[DecodedFrame]:
        nonlocal closed
        frames: list[DecodedFrame] = []
        deadline = loop.time() + timeout
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                data = await asyncio.wait_for(reader.read(4096), timeout=remaining)
            except TimeoutError:
                break
            if not data:
                closed = True
                break
            now = time.time()
            for raw in splitter.feed(data):
                frame = rx.decode("rx", raw, now)
                emit(frame)
                frames.append(frame)
            if frames:
                deadline = min(deadline, loop.time() + 0.2)
        return [f for f in frames if f.valid and f.crc_ok and f.source is not None]

    result = Probe(None, "", f"No DNP3 outstation answered on {host}:{port} for addresses {low} to {high}.")
    try:
        progress("Waiting for a frame the outstation sends on connect")
        frames = await receive(ON_CONNECT_WAIT)
        if frames:
            first = frames[0]
            what = first.summary.split("  |  ")[0]
            return Probe(
                first.source,
                "frame sent on connect",
                f"The outstation sent {what} as soon as the connection opened. Its source field is {first.source}.",
            )
        address = low
        while address <= high:
            if closed or reader.at_eof() or writer.is_closing():
                return closed_result()
            last = min(address + SWEEP_BATCH - 1, high)
            progress(f"Sending Request Link Status to addresses {address} to {last}")
            for destination in range(address, last + 1):
                if writer.is_closing():
                    break
                raw = build_link_frame(REQUEST_LINK_STATUS, destination, master)
                writer.write(raw)
                emit(tx.decode("tx", raw, time.time()))
                if destination % 8 == 7:
                    await asyncio.sleep(0)
            if writer.is_closing():
                await receive(0.2)
                return closed_result()
            await writer.drain()
            frames = await receive(0.3 if last < high else 1.5)
            answers = [frame for frame in frames if frame.link_function == "LINK_STATUS"]
            if answers:
                frame = answers[0]
                return Probe(
                    frame.source,
                    "link status sweep",
                    f"Address {frame.source} answered Request Link Status with {frame.link_function}.",
                )
            if frames:
                frame = frames[0]
                what = frame.summary.split("  |  ")[0]
                return Probe(
                    frame.source,
                    "frame sent while sweeping",
                    f"The outstation did not answer Request Link Status, but it sent {what} while the sweep "
                    f"was running. Its source field is {frame.source}.",
                )
            address = last + 1
        if closed:
            return closed_result()
        if splitter.discarded:
            result = Probe(
                None,
                "",
                f"The service on {host}:{port} answered with {splitter.discarded} bytes that are not DNP3, "
                "so it is probably not a DNP3 outstation.",
            )
    except (OSError, ConnectionError):
        result = closed_result()
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=1)
        except Exception:
            pass
    return result


async def _run_pool(items: list, worker, workers: int, stop: asyncio.Event) -> None:
    queue: asyncio.Queue = asyncio.Queue()
    for item in items:
        queue.put_nowait(item)

    async def loop() -> None:
        while not stop.is_set():
            try:
                item = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            await worker(item)

    await asyncio.gather(*(loop() for _ in range(min(workers, max(len(items), 1)))))


async def scan(
    hosts: list[str],
    ports: list[int],
    master: int,
    low: int,
    high: int,
    stop: asyncio.Event,
    on_progress,
    on_hit,
) -> str:
    started = time.time()
    all_ports = len(ports) > 1024
    if all_ports and len(hosts) > MAX_HOSTS_ALL_PORTS:
        return f"A scan of {len(ports)} ports is limited to {MAX_HOSTS_ALL_PORTS} hosts. Narrow the target."

    if all_ports and len(hosts) > ALIVE_CHECK_ABOVE:
        alive: list[str] = []
        done = 0

        async def check_host(host: str) -> None:
            nonlocal done
            states = await asyncio.gather(*(check_port(host, port) for port in ALIVE_PORTS))
            if any(state != "silent" for state in states):
                alive.append(host)
            done += 1
            on_progress(done, len(hosts), f"Finding hosts that are up: {done} of {len(hosts)} checked, {len(alive)} up")

        await _run_pool(hosts, check_host, 32, stop)
        if stop.is_set():
            return "Stopped."
        if not alive:
            return f"None of the {len(hosts)} hosts answered, so no port scan was run."
        hosts = sorted(alive, key=lambda h: tuple(int(x) for x in h.split(".")))

    total = len(hosts) * len(ports)
    open_ports: list[tuple[str, int]] = []
    done = 0
    last_report = 0.0

    async def check(target: tuple[str, int]) -> None:
        nonlocal done, last_report
        host, port = target
        if await check_port(host, port) == "open":
            open_ports.append(target)
        done += 1
        now = time.time()
        if now - last_report > 0.1 or done == total:
            last_report = now
            on_progress(done, total, f"Checking ports: {done} of {total}, {len(open_ports)} open")

    targets = [(host, port) for host in hosts for port in ports]
    await _run_pool(targets, check, CONNECT_WORKERS, stop)
    if stop.is_set():
        return "Stopped."

    open_ports.sort(key=lambda t: (tuple(int(x) for x in t[0].split(".")), t[1]))
    confirmed = 0
    other = 0
    probed = 0
    own = local_addresses()
    locks: dict[str, asyncio.Lock] = {}

    async def probe(target: tuple[str, int]) -> None:
        nonlocal confirmed, other, probed
        host, port = target
        key = "this machine" if host in own or host.startswith("127.") else host
        async with locks.setdefault(key, asyncio.Lock()):
            result = await probe_dnp3(host, port, master, low, high, connect_timeout=3.0)
        probed += 1
        if result.address is not None:
            confirmed += 1
            on_hit(Hit(host, port, result.address, result.method, result.detail))
        else:
            other += 1
            if not all_ports:
                on_hit(Hit(host, port, None, "open, no DNP3 answer", result.detail))
        on_progress(
            probed, len(open_ports), f"Asking open ports for DNP3: {probed} of {len(open_ports)}, {confirmed} outstations"
        )

    await _run_pool(open_ports, probe, PROBE_WORKERS, stop)
    if stop.is_set():
        return "Stopped."

    seconds = time.time() - started
    summary = f"Done in {seconds:.1f} s. {confirmed} DNP3 outstation{'s' if confirmed != 1 else ''} found"
    summary += f" on {len(hosts)} host{'s' if len(hosts) != 1 else ''} and {len(ports)} port{'s' if len(ports) != 1 else ''}."
    if other:
        summary += f" {other} other open port{'s' if other != 1 else ''} gave no DNP3 answer for addresses {low} to {high}."
    return summary
