"""Metadados de empacotamento que quebram em silencio se ninguem conferir.

O pyproject.toml nao le a versao do codigo, entao ela pode divergir do CHANGELOG, e o
comando `secscan` so existe se o ponto de entrada apontar para algo que o modulo tem.
"""
import importlib
import re
import sys
import tomllib
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))


def _projeto():
    with open(RAIZ / "pyproject.toml", "rb") as f:
        return tomllib.load(f)["project"]


class TestPackaging(unittest.TestCase):
    def test_version_matches_top_changelog_entry(self):
        topo = re.search(r"^## (\d+\.\d+\.\d+)\b", (RAIZ / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
        self.assertIsNotNone(topo, "CHANGELOG.md sem entrada de versao")
        self.assertEqual(_projeto()["version"], topo.group(1))

    def test_console_script_points_to_a_callable(self):
        alvo = _projeto()["scripts"]["secscan"]
        modulo, _, funcao = alvo.partition(":")
        self.assertTrue(callable(getattr(importlib.import_module(modulo), funcao, None)), alvo)

    def test_metadata_pypi_requires(self):
        p = _projeto()
        for campo in ("name", "version", "description", "readme", "requires-python", "license", "urls"):
            self.assertIn(campo, p)
        self.assertEqual(p["name"], "secscan-kit")
        self.assertTrue(p["requires-python"].startswith(">=3.11"))

    def test_sdist_ships_the_files_pypi_shows(self):
        self.assertTrue((RAIZ / "LICENSE").is_file())
        self.assertTrue((RAIZ / _projeto()["readme"]).is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
