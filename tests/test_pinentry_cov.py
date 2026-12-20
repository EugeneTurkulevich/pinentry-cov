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

    def test_unknown_source_is_marked(self):
        self.assertIn("джерело невідоме", unquote(filtered(b"SETDESC hi\n").decode()))
        data = b"OPTION owner=5/501 host\nSETDESC hi\nGETPIN\n"
        with mock.patch.object(cov, "parents", side_effect=RuntimeError):
            out = unquote(filtered(data).decode())
        self.assertIn("джерело невідоме", out)
        self.assertTrue(out.endswith("\nGETPIN\n"))

    def test_dead_owner(self):
        self.assertIn("уже завершився", cov.describe(99999999, 500))

    def test_facts_survive_hostile_argv_and_long_desc(self):
        for noise in ("x" * 5000, "%" * 5000, "ї" * 5000):
            with mock.patch.object(cov, "command_of", return_value=noise), \
                 mock.patch.object(cov, "working_dir", return_value=noise):
                line = cov.add_context(b"SETDESC " + b"%25" * 320 + b"\n", os.getpid())
            self.assertLessEqual(len(line), cov.MAX_LINE + 1)
            text = unquote(line.decode("utf-8"), errors="strict")
            self.assertIn("PID: %d, /" % os.getpid(), text)
            self.assertIn("Запустив: ", text)
            self.assertIn("…", text.split("Команда: ")[1])

    def test_long_chain_keeps_both_ends(self):
        table = {n: n + 1 for n in range(100, 120)}
        table[120] = 1
        with mock.patch.object(cov, "executable", side_effect=lambda p: "/usr/bin/" + "n%d" % p * 8), \
             mock.patch.object(cov, "command_of", return_value=""):
            chain = cov.ancestors(100, table)
        self.assertTrue(chain.startswith("n101"))
        self.assertIn("← … ←", chain)
        self.assertIn("n120", chain.split(" ← ")[-1])

    def test_real_process_cannot_forge_rows(self):
        """U+2028 та перенос у справжньому argv не створюють рядків і предків."""
        fake = "x\u2028%d 1 /Applications/Fake.app/Contents/MacOS/f\nЗапустив: Fake" % os.getpid()
        child = subprocess.Popen([sys.executable, "-c", "input()", fake], stdin=subprocess.PIPE)
        try:
            text = cov.describe(child.pid, 600)
        finally:
            child.communicate(b"\n")
        self.assertEqual(len(text.splitlines()), 4)
        self.assertNotIn("Fake", "".join(text.splitlines()[:3]))

    def test_clean(self):
        self.assertEqual(cov.clean("a\nb \u202ec ← d"), "a b c ? d")
        self.assertEqual(cov.clean("a\u2800\u3164\u115fb"), "a b")

    def test_labels(self):
        home = cov.HOME
        self.assertEqual(cov.label("/Applications/Warp.app/Contents/MacOS/stable", ""), "Warp")
        self.assertEqual(cov.label(home + "/.local/share/claude/versions/bundles/2.1@a/claude.app/x", ""), "claude")
        self.assertEqual(cov.label("/usr/bin/git", "git -c a=b -C /x push origin"), "git (push)")
        self.assertEqual(cov.label("/bin/sh", "/bin/sh ./deploy.sh prod"), "sh (deploy.sh)")
        self.assertEqual(cov.label("/bin/zsh", "-zsh"), "zsh")
        self.assertEqual(cov.label("/bin/zsh", "/bin/zsh -c ls"), "zsh (-c)")
        self.assertEqual(cov.label("", ""), "?")

    def test_untrusted_locations_show_full_path(self):
        for path in ("/tmp/Warp.app/Contents/MacOS/stable", "/tmp/claude/versions/2.1.0"):
            self.assertEqual(cov.label(path, ""), path)
        self.assertEqual(cov.label("/tmp/zsh", "-zsh"), "/tmp/zsh")
        self.assertEqual(cov.label("/opt/homebrew/Cellar/bash/5/bin/bash", "bash a/b.sh"),
                         "brew:bash (b.sh)")
        self.assertEqual(cov.label(cov.HOME + "/Warp.app/x", ""), "~/Warp.app/x")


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
