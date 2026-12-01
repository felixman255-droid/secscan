"""Comportamento de `run()`: timeout mata a arvore, ambiente chega ao filho.

O caso que originou estes testes: o semgrep-core e neto do processo lancado.
`subprocess.run(timeout=...)` matava so o pai; o neto continuava vivo, segurava
a pasta e o run seguinte encontrava o ambiente ocupado.
"""
import sys
import tempfile
import time
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
import secscan as s  # noqa: E402


class TestRun(unittest.TestCase):
    def test_timeout_kills_the_grandchild(self):
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td) / "alive.txt"
            grand = (f"import time, pathlib; time.sleep(3); "
                     f"pathlib.Path(r'{marker}').write_text('alive')")
            code = ("import subprocess, sys, time\n"
                    f"subprocess.Popen([sys.executable, '-c', {grand!r}])\n"
                    "time.sleep(30)\n")
            rc, out, dt = s.run([sys.executable, "-c", code], "teste", timeout=1)
            self.assertEqual(rc, 124, out)
            time.sleep(5)
            self.assertFalse(marker.exists(),
                             "o neto sobreviveu ao timeout e escreveu o marcador")

    def test_semgrep_env_is_short_and_exists(self):
        env = s.semgrep_env()
        self.assertEqual(env["TMP"], env["TEMP"])
        self.assertTrue(Path(env["TEMP"]).is_dir())
        self.assertLess(len(env["TEMP"]), 90, env["TEMP"])

    def test_run_passes_env_to_the_child(self):
        env = s.semgrep_env()
        rc, out, dt = s.run(
            [sys.executable, "-c", "import os;print(os.environ.get('TEMP',''))"],
            "env", timeout=30, env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.strip(), env["TEMP"])

    def test_missing_binary_still_returns_127(self):
        rc, out, dt = s.run(["binario-que-nao-existe-zorobot"], "x", timeout=5)
        self.assertEqual(rc, 127)
        self.assertIn("nao encontrado", out)


if __name__ == "__main__":
    unittest.main()
