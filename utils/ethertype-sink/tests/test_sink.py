"""Run with a fresh Linux network and mount namespace (see AGENTS.md)."""

from contextlib import contextmanager
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import time
import unittest

PROGRAM = "src/ethertype-sink"
DEVICE = "sink0"
TYPE = "0x8899"


def run(*args, **kwargs):
    return subprocess.run(args, timeout=4, capture_output=True, **kwargs)


def ip(*args):
    run("ip", *args, check=True)


def drops(dev=DEVICE):
    return int(Path(f"/sys/class/net/{dev}/statistics/rx_dropped").read_text())


def wait_for(condition):
    deadline = time.monotonic() + 3
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("Timed out waiting for listener or counter")
        time.sleep(0.01)


def send(ethertype=0x8899, count=1, peer="peer0"):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
        sock.bind((peer, 0))
        frame = bytes.fromhex("ffffffffffff020000000001")
        frame += ethertype.to_bytes(2, "big") + bytes(46)
        for _ in range(count):
            sock.send(frame)


@contextmanager
def listener(dev=DEVICE, protocol=TYPE):
    proc = subprocess.Popen([PROGRAM, dev, protocol])
    path = Path(f"/proc/{proc.pid}/status")
    nobody = pwd.getpwnam("nobody")

    def ready():
        if proc.poll() is not None:
            raise AssertionError(f"Listener exited with {proc.returncode}")
        status = path.read_text()
        return (f"Uid:\t{nobody.pw_uid}\t" in status
                and f"Gid:\t{nobody.pw_gid}\t" in status
                and "CapEff:\t0000000000000000" in status
                and "NoNewPrivs:\t1" in status
                and "Seccomp:\t2" in status
                and "State:\tS" in status)

    try:
        wait_for(ready)
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
            raise


class SinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if socket.if_nameindex() != [(1, "lo")]:
            raise RuntimeError("Use a fresh private network namespace")

    def pair(self, dev, peer):
        ip("link", "add", dev, "type", "veth", "peer", "name", peer)
        self.addCleanup(self.remove, peer)
        for name in (dev, peer):
            ip("link", "set", name, "up")

    @staticmethod
    def remove(name):
        if name in dict(socket.if_nameindex()).values():
            ip("link", "del", name)

    def setUp(self):
        self.pair(DEVICE, "peer0")

    def test_invalid(self):
        for args in ([], ["", TYPE], ["x" * 16, TYPE], ["bad/name", TYPE],
                     [DEVICE, "0x0003"], [DEVICE, "0x05ff"], [DEVICE, "0x10000"],
                     [DEVICE, "0x8899x"], [DEVICE, "-1"], [DEVICE, ""]):
            with self.subTest(args=args):
                self.assertEqual(run(PROGRAM, *args).returncode, 2)
        self.assertEqual(run(PROGRAM, "missing0", TYPE).returncode, 1)

    def test_validation(self):
        result = run(PROGRAM, "--check", "missing0", "0x88B5", check=True)
        self.assertEqual(result.stdout, b"0x88b5\n")
        self.assertEqual(run(PROGRAM, "--check", DEVICE, "bad").returncode, 2)

    def test_listener(self):
        before = drops()
        send()
        wait_for(lambda: drops() == before + 1)
        with listener() as proc:
            send(count=5000)
            send(0x88b5)
            wait_for(lambda: drops() >= before + 2)
            self.assertEqual(drops(), before + 2)
            self.assertIsNone(proc.poll())
        self.assertEqual(proc.returncode, -signal.SIGTERM)
        send()
        wait_for(lambda: drops() == before + 3)

    def test_multiple_and_isolation(self):
        self.pair("other0", "other1")
        with listener(), listener(protocol="0x88b5"):
            send()
            send(0x88b5)
            send(peer="other1")
            wait_for(lambda: drops("other0") == 1)
            self.assertEqual(drops(), 0)

    def test_forwarding(self):
        ip("link", "add", "testbr", "type", "bridge")
        self.addCleanup(ip, "link", "del", "testbr")
        self.pair("port1", "peer1")
        for dev in (DEVICE, "port1"):
            ip("link", "set", dev, "master", "testbr")
        ip("link", "set", "testbr", "up")
        with listener("testbr"), socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW) as receiver:
            receiver.bind(("peer1", 0x8899))
            receiver.settimeout(2)
            before = drops("testbr")
            send()
            self.assertEqual(receiver.recv(100)[12:14], b"\x88\x99")
            self.assertEqual(drops("testbr"), before)

    def test_recreate(self):
        old = socket.if_nametoindex(DEVICE)
        with listener() as proc:
            ip("link", "del", DEVICE)
            self.assertEqual(proc.wait(timeout=3), 1)
        self.pair(DEVICE, "peer0")
        self.assertNotEqual(old, socket.if_nametoindex(DEVICE))
        with listener():
            send()
            send(0x88b5)
            wait_for(lambda: drops() == 1)

    def test_rename(self):
        with listener() as proc:
            ip("link", "set", DEVICE, "down")
            ip("link", "set", DEVICE, "name", "changed")
            self.assertEqual(proc.wait(timeout=3), 1)


if __name__ == "__main__":
    unittest.main()
