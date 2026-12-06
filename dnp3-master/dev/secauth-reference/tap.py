import socket
import sys
import threading
import time

listen, target, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
start = time.time()


def pump(src, dst, tag, log):
    try:
        while True:
            data = src.recv(4096)
            if not data:
                break
            with lock:
                log.write(f"{time.time() - start:9.3f} {tag} {data.hex()}\n")
                log.flush()
            dst.sendall(data)
    except OSError:
        pass
    for s in (src, dst):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", listen))
server.listen(1)
with open(out, "a") as log:
    while True:
        client, _ = server.accept()
        upstream = socket.create_connection(("127.0.0.1", target))
        with lock:
            log.write(f"{time.time() - start:9.3f} -- connection\n")
        a = threading.Thread(target=pump, args=(client, upstream, "M>", log), daemon=True)
        b = threading.Thread(target=pump, args=(upstream, client, "O>", log), daemon=True)
        a.start()
        b.start()
        a.join()
        b.join()
