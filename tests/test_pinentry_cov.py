import importlib.machinery
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from urllib.parse import unquote

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "pinentry-cov")
loader = importlib.machinery.SourceFileLoader("cov", SCRIPT)
cov = importlib.util.module_from_spec(importlib.util.spec_from_loader("cov", loader))
loader.exec_module(cov)


def filtered(data):
    sink = io.BytesIO()
    cov.filter_commands(io.BytesIO(data), sink)
    return sink.getvalue()


class Filter(unittest.TestCase):
    def test_context_added_only_to_setdesc(self):
        data = b"OPTION owner=%d/501 host\nSETPROMPT PIN\nSETDESC hi\nGETPIN\n" % os.getpid()
        out = filtered(data).split(b"\n")
        self.assertEqual(out[1], b"SETPROMPT PIN")
        self.assertTrue(out[2].startswith(b"SETDESC hi%0A%0A"))
        self.assertIn("PID: %d" % os.getpid(), unquote(out[2].decode()))
        self.assertEqual(out[3], b"GETPIN")

    def test_without_owner_unchanged(self):
        self.assertEqual(filtered(b"SETDESC hi\nGETPIN\n"), b"SETDESC hi\nGETPIN\n")

    def test_failure_passes_line_through(self):
        data = b"OPTION owner=5/501 host\nSETDESC hi\nGETPIN\n"
        with mock.patch.object(cov, "process_table", side_effect=RuntimeError):
            self.assertEqual(filtered(data), data)

    def test_dead_owner(self):
        self.assertIn("уже завершився", cov.describe(99999999))

    def test_line_limit_and_whole_characters(self):
        line = cov.add_context(b"SETDESC x\n", "ї%" * 2000)
        self.assertLessEqual(len(line), cov.MAX_LINE + 1)
        line.decode("utf-8")
        self.assertRegex(line.decode(), r"(ї|%25)\n$")

    def test_full_description_unchanged(self):
        line = b"SETDESC " + b"x" * 992 + b"\n"
        self.assertEqual(cov.add_context(line, "ctx"), line)

    def test_argv_cannot_forge_lines(self):
        self.assertEqual(cov.clean("a\nЗапит: \u202eb", 50), "a Запит: b")

    def test_labels(self):
        self.assertEqual(cov.label("/Applications/Warp.app/Contents/MacOS/stable x"), "Warp")
        self.assertEqual(cov.label("git -c a=b -C /x push origin"), "git push")
        self.assertEqual(cov.label("/bin/sh ./deploy.sh prod"), "deploy.sh")
        self.assertIsNone(cov.label("-zsh"))
        self.assertIsNone(cov.label("/bin/zsh -c ls"))


class Process(unittest.TestCase):
    def test_pid_and_pin_stream(self):
        """Бекенд має PID, запущений агентом, а відповідь доходить без змін."""
        code = ("import importlib.machinery as m, sys; sys.dont_write_bytecode = True; "
                "m.SourceFileLoader('cov', sys.argv[1]).load_module().main(sys.argv[2])")
        with tempfile.TemporaryDirectory() as home:
            proc = subprocess.Popen(
                [sys.executable, "-W", "ignore", "-c", code, SCRIPT,
                 os.path.join(HERE, "fake-pinentry")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                env=dict(os.environ, GNUPGHOME=home))
            out, _ = proc.communicate(b"GETINFO pid\nGETPIN\nBYE\n", timeout=10)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(out.decode().split("\n"),
                         ["OK ready", "D %d" % proc.pid, "OK", "D test", "OK", "OK", ""])


if __name__ == "__main__":
    unittest.main()
