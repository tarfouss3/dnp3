import subprocess
import sys
import time

from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication

from dnp3_master.app import MainWindow

B, OUT = sys.argv[1], sys.argv[2]
PORT = 20030
app = QApplication([])
app.setStyle("Fusion")
fails = 0


def check(name, ok, detail=""):
    global fails
    fails += not ok
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def wait(cond, seconds):
    end = time.time() + seconds
    while time.time() < end and not cond():
        QTest.qWait(50)
    return cond()


def run(tag, hmac, wrap, mode, key, user=1, expect_keys=True, perms="all", extra=None):
    outs = subprocess.Popen(
        [f"{B}/outstation-sa-demo", str(PORT), hmac, wrap, mode, perms],
        stdin=subprocess.PIPE,
        stdout=open(f"{OUT}/out-{tag}.log", "w"),
        stderr=subprocess.STDOUT,
    )
    QTest.qWait(700)
    w = MainWindow(None)
    w.resize(1500, 900)
    w.port.setValue(PORT)
    w.outstation.setValue(10)
    notices = []
    results = []
    w.engine.notice.connect(lambda level, text: notices.append(text))
    w.engine.command_done.connect(results.append)
    if key is not None:
        w.auth_enabled, w.auth_user, w.auth_key = True, user, key
        w.secure.setText(f"Secure Auth: user {user}")
    w.show()
    w.connect_button.click()
    wait(lambda: w.state == "connected" and not w.busy and (w.points.items or notices), 12)
    QTest.qWait(1500)
    label = w.secure_label.text() if w.secure_label.isVisibleTo(w) else ""
    print(f"--- {tag}: {hmac} {wrap} {mode}  label={label!r}", flush=True)

    def command(kind, index, value, cmode, analog="int32"):
        results.clear()
        notices.clear()
        w.engine.send_command(kind, index, value, cmode, analog)
        wait(lambda: results, 14)
        return results[0] if results else None

    if extra is not None:
        extra(tag, w, command, notices, label)
    elif expect_keys:
        check(f"{tag} session keys set", label.startswith("Secure Auth: session keys set"), label)
        check(f"{tag} integrity poll filled the points", len(w.points.items) > 0, str(len(w.points.items)))
        r = command("crob", 0, "LATCH_ON", "sbo")
        check(f"{tag} select then operate", r is not None and [s for _, s in r.stages] == ["SUCCESS", "SUCCESS"], str(r and r.stages) + str(notices))
        r = command("crob", 1, "LATCH_OFF", "direct")
        check(f"{tag} direct operate", r is not None and [s for _, s in r.stages] == ["SUCCESS"], str(r and r.stages) + str(notices))
        r = command("analog", 0, 1234.0, "direct", "int16")
        check(f"{tag} analog direct operate", r is not None and [s for _, s in r.stages] == ["SUCCESS"], str(r and r.stages) + str(notices))
        notices.clear()
        w.engine.clear_restart()
        wait(lambda: not w.busy, 3)
        wait(lambda: "DEVICE_RESTART" not in w.iin_label.text(), 8)
        check(f"{tag} clear restart write accepted", "DEVICE_RESTART" not in w.iin_label.text(), w.iin_label.text() + str(notices))
        notices.clear()
        w.engine.event_poll()
        QTest.qWait(1500)
        check(f"{tag} event poll without errors", not notices, str(notices))
        runner = w.engine._runner
        check(f"{tag} challenges were answered", runner is not None and runner.replies > 0, str(runner and runner.replies))
    else:
        check(f"{tag} no session keys", not label.startswith("Secure Auth: session keys set"), label)
        print("     notices:", notices, flush=True)
        r = command("crob", 0, "LATCH_ON", "direct")
        print("     command:", r and r.stages, r and r.error, notices, flush=True)
        check(f"{tag} command is not reported as success", r is not None and [s for _, s in r.stages] != ["SUCCESS"])
    w.grab().save(f"{OUT}/{tag}.png")
    w.connect_button.click()
    QTest.qWait(600)
    w.close()
    outs.kill()
    outs.wait()
    QTest.qWait(400)


def limited(tag, w, command, notices, label):
    check(f"{tag} session keys set", label.startswith("Secure Auth: session keys set"), label)
    r = command("crob", 0, "LATCH_ON", "direct")
    print("     command:", r and r.stages, r and r.error, notices, flush=True)
    check(f"{tag} forbidden command reports authorization failed", r is not None and r.stages == [("DIRECT OPERATE", "NOT AUTHORIZED")] and any("Authorization failed" in n for n in notices))
    notices.clear()
    w.engine.clear_restart()
    wait(lambda: "DEVICE_RESTART" not in w.iin_label.text(), 8)
    check(f"{tag} permitted write still works", "DEVICE_RESTART" not in w.iin_label.text(), w.iin_label.text() + str(notices))


def rekey(tag, w, command, notices, label):
    from dnp3_master import secauth

    check(f"{tag} session keys set", label.startswith("Secure Auth: session keys set"), label)
    runner = w.engine._runner
    first, first_keys = runner.keyed_at, runner.keys
    secauth.REKEY_SECONDS = 2.0
    QTest.qWait(2600)
    r = command("crob", 0, "LATCH_ON", "sbo")
    check(f"{tag} keys were replaced before the command", runner.keyed_at > first and runner.keys != first_keys)
    check(f"{tag} command after the key change", r is not None and [s for _, s in r.stages] == ["SUCCESS", "SUCCESS"], str(r and r.stages) + str(notices))
    secauth.REKEY_SECONDS = 600.0
    runner.keys = secauth.new_session_keys()
    r = command("crob", 0, "LATCH_OFF", "direct")
    print("     wrong session keys:", r and r.stages, notices, flush=True)
    check(f"{tag} stale keys are reported", r is not None and r.stages == [("DIRECT OPERATE", "AUTHENTICATION FAILED")] and runner.keys is None)
    r = command("crob", 0, "LATCH_OFF", "direct")
    check(f"{tag} next command sets new keys and works", r is not None and [s for _, s in r.stages] == ["SUCCESS"] and runner.keys is not None, str(r and r.stages) + str(notices))


FF16, FF32 = bytes([0xFF]) * 16, bytes([0xFF]) * 32
which = sys.argv[3:] or ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"]
cases = {
    "a": ("sha256-16", "aes128", "optional", FF16, 1, True),
    "b": ("sha256-8", "aes128", "optional", FF16, 1, True),
    "c": ("sha1-10", "aes128", "optional", FF16, 1, True),
    "d": ("sha1-8", "aes128", "optional", FF16, 1, True),
    "e": ("sha256-16", "aes256", "optional", FF32, 1, True),
    "f": ("sha256-16", "aes128", "everything", FF16, 1, True),
    "g": ("sha256-16", "aes128", "optional", bytes([0xAA]) * 16, 1, False),
    "h": ("sha256-16", "aes128", "optional", None, 1, False),
    "i": ("sha256-16", "aes128", "optional", FF32, 1, False),
    "j": ("sha256-16", "aes128", "optional", FF16, 5, False),
    "k": ("sha256-16", "aes128", "optional", FF16, 1, True, "limited", limited),
    "l": ("sha256-16", "aes128", "optional", FF16, 1, True, "all", rekey),
}
for name in which:
    run(name, *cases[name])
print("FAILS", fails)
sys.exit(1 if fails else 0)
