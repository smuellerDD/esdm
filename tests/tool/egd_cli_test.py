"""Drive the EGD-only tool through the last read of a seeding wait."""

import os
import resource
import socket
import subprocess
import sys
import tempfile
import unittest

TOOL = sys.argv.pop(1)
# Commands and state flags from service-egd/esdm_egd_protocol.h.
STATE = b"\xe3"
EMPTY = bytes(4)
UNSEEDED = b"\x01" + EMPTY
SEEDED = b"\x01\x00\x00\x00\x03"
UNSEEDED_READ = b"\xeb\xe2\x00\x00\x00\x01"
BLOCKING_READ = b"\x02\x01"
READ_ONE = b"\xeb\x01\x00\x00\x00\x01"
ONE_BYTE = b"\x00\x00\x00\x01x"


class Tool(unittest.TestCase):
    def exchange(self, args, pairs, status, output=os.devnull):
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as server:
            path = tmp + "/egd"
            server.bind(path)
            server.listen()
            server.settimeout(5)
            with open(output, "wb") as out, subprocess.Popen(
                [TOOL, *args], env=dict(os.environ, ESDM_EGD_SOCKET=path), stdout=out
            ) as child:
                try:
                    conn, _ = server.accept()
                    with conn:
                        conn.settimeout(5)
                        for request, reply in pairs:
                            self.assertEqual(conn.recv(len(request), socket.MSG_WAITALL), request)
                            conn.sendall(reply)
                        self.assertEqual(conn.recv(1), b"", "unexpected extra request")
                    self.assertEqual(child.wait(timeout=5), status)
                finally:
                    if child.poll() is None:
                        child.kill()

    def test_unseeded(self):
        self.exchange(
            ["--allow-unseeded", "-r", "1"],
            [(UNSEEDED_READ, EMPTY), (STATE, UNSEEDED)],
            1,
        )

    def test_operational_reseed(self):
        self.exchange(
            ["--allow-unseeded", "-r", "1"],
            [(UNSEEDED_READ, EMPTY), (STATE, SEEDED), (BLOCKING_READ, b"x")],
            0,
        )

    def test_last_attempt(self):
        self.exchange(
            ["-w", "1"],
            [(STATE, UNSEEDED), (READ_ONE, ONE_BYTE), (STATE, SEEDED)],
            0,
        )

    def stress(self, setup, duration=0, size=32):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [TOOL, "--stress-delay", "--stress-duration", str(duration),
                 "--stress-request-size", str(size)],
                env=dict(os.environ, ESDM_EGD_SOCKET=tmp + "/absent"),
                preexec_fn=setup, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, timeout=5, check=True,
            )
        self.assertIn("Total calls/sec: 0.00", result.stdout)
        self.assertRegex(result.stdout, r"Total Byte/sec:\s+0 B/s")

    def test_closed_stdin(self):
        self.stress(lambda: os.close(0))

    def test_failed_reads(self):
        self.stress(None, duration=1)

    def test_no_spare_descriptor(self):
        # Only the two ends of the worker socket fit after standard I/O.
        def limit():
            resource.setrlimit(resource.RLIMIT_NOFILE, (5, 5))

        self.stress(limit, duration=1)

    def test_failed_allocation(self):
        # The worker must still notify the collector if malloc fails.
        def limit():
            resource.setrlimit(resource.RLIMIT_AS, (100_000_000, 100_000_000))

        self.stress(limit, duration=1, size=160_000_000)

    def test_output_error(self):
        self.exchange(["-r", "1"], [(BLOCKING_READ, b"x")], 1, "/dev/full")


if __name__ == "__main__":
    unittest.main()
