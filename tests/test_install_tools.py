"""`secscan --install-tools`: baixa os scanners quando o pacote veio do PyPI.

O pacote do PyPI leva so o secscan.py. Esta opcao faz o que install.sh e
install.ps1 fazem: versoes fixas, SHA-256 conferido antes de gravar qualquer
coisa. Os testes nao usam a rede: o download e o pip entram por parametro.
"""
import io
import hashlib
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
import secscan as s  # noqa: E402

PLATAFORMAS = (("Linux", "x86_64"), ("Linux", "aarch64"), ("Darwin", "x86_64"),
               ("Darwin", "arm64"), ("Windows", "AMD64"), ("Windows", "ARM64"))


def _tar(membros):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for nome, dados in membros.items():
            info = tarfile.TarInfo(nome)
            info.size = len(dados)
            tf.addfile(info, io.BytesIO(dados))
    return buf.getvalue()


def _zip(membros):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for nome, dados in membros.items():
            zf.writestr(nome, dados)
    return buf.getvalue()


class TestPlano(unittest.TestCase):
    def test_hashes_e_versoes_batem_com_os_instaladores(self):
        # Uma tabela copiada pode divergir dos scripts em silencio: o teste le os dois.
        sh = (RAIZ / "install.sh").read_text(encoding="utf-8")
        ps = (RAIZ / "install.ps1").read_text(encoding="utf-8")
        for nome, ver in s.TOOL_VERSIONS.items():
            self.assertIn(ver, sh, nome)
            self.assertIn(ver, ps, nome)
        self.assertIn(s.SEMGREP_VERSION, sh)
        self.assertIn(s.SEMGREP_VERSION, ps)
        for sistema, maquina in PLATAFORMAS:
            fonte = ps if sistema == "Windows" else sh
            for item in s.tools_plan(sistema, maquina):
                self.assertIn(item["sha256"], fonte, f"{item['name']} {sistema}/{maquina}")
                self.assertRegex(item["sha256"], r"^[0-9a-f]{64}$")

    def test_url_usa_a_versao_fixa_e_o_dominio_oficial(self):
        for sistema, maquina in PLATAFORMAS:
            for item in s.tools_plan(sistema, maquina):
                self.assertTrue(item["url"].startswith("https://github.com/"), item["url"])
                self.assertIn(s.TOOL_VERSIONS[item["name"]], item["url"])

    def test_windows_usa_exe_e_zip(self):
        plano = {i["name"]: i for i in s.tools_plan("Windows", "AMD64")}
        self.assertTrue(plano["osv-scanner"]["url"].endswith(".exe"))
        self.assertTrue(plano["gitleaks"]["url"].endswith(".zip"))
        self.assertEqual(plano["trivy"]["member"], "trivy.exe")

    def test_plataforma_sem_hash_fixado_recusa(self):
        with self.assertRaises(s.ToolInstallError):
            s.tools_plan("Linux", "riscv64")
        with self.assertRaises(s.ToolInstallError):
            s.tools_plan("FreeBSD", "x86_64")


class TestInstala(unittest.TestCase):
    def _plano(self, corpo_gl=b"GL", corpo_osv=b"OSV", corpo_trv=b"TRV"):
        gl = _tar({"gitleaks": corpo_gl})
        trv = _tar({"trivy": corpo_trv})
        itens = [
            {"name": "gitleaks", "url": "u://gl", "sha256": hashlib.sha256(gl).hexdigest(),
             "kind": "tar.gz", "member": "gitleaks"},
            {"name": "osv-scanner", "url": "u://osv", "sha256": hashlib.sha256(corpo_osv).hexdigest(),
             "kind": "raw", "member": "osv-scanner"},
            {"name": "trivy", "url": "u://trv", "sha256": hashlib.sha256(trv).hexdigest(),
             "kind": "tar.gz", "member": "trivy"},
        ]
        return itens, {"u://gl": gl, "u://osv": corpo_osv, "u://trv": trv}

    def _roda(self, td, plano, dados, run=None, **kw):
        saida = []

        def fetch(url, destino):
            Path(destino).write_bytes(dados[url])

        chamadas = []

        def run_ok(cmd, **_):
            chamadas.append(list(map(str, cmd)))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        rc = s.install_tools(Path(td), plan=plano, fetch=fetch, run=run or run_ok,
                             out=saida.append, **kw)
        return rc, saida, chamadas

    def test_instala_os_tres_binarios_com_hash_ok(self):
        plano, dados = self._plano()
        with tempfile.TemporaryDirectory() as td:
            rc, _, _ = self._roda(td, plano, dados)
            self.assertEqual(rc, 0)
            self.assertEqual((Path(td) / "bin" / "gitleaks").read_bytes(), b"GL")
            self.assertEqual((Path(td) / "bin" / "osv-scanner").read_bytes(), b"OSV")
            self.assertEqual((Path(td) / "bin" / "trivy").read_bytes(), b"TRV")

    def test_hash_errado_descarta_e_falha(self):
        plano, dados = self._plano()
        dados["u://osv"] = b"ADULTERADO"
        with tempfile.TemporaryDirectory() as td:
            rc, saida, _ = self._roda(td, plano, dados)
            self.assertEqual(rc, 2)
            self.assertFalse((Path(td) / "bin" / "osv-scanner").exists())
            self.assertIn("checksum", "\n".join(saida))

    def test_hash_errado_nao_deixa_o_binario_anterior_trocado(self):
        plano, dados = self._plano()
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "bin").mkdir()
            (Path(td) / "bin" / "gitleaks").write_bytes(b"ANTIGO")
            dados["u://gl"] = _tar({"gitleaks": b"OUTRO"})
            rc, _, _ = self._roda(td, plano, dados)
            self.assertEqual(rc, 2)
            self.assertEqual((Path(td) / "bin" / "gitleaks").read_bytes(), b"ANTIGO")

    def test_extrai_so_o_membro_pedido_sem_atravessar_pastas(self):
        gl = _tar({"../fora": b"X", "gitleaks": b"GL"})
        plano, dados = self._plano()
        plano[0]["sha256"] = hashlib.sha256(gl).hexdigest()
        dados["u://gl"] = gl
        with tempfile.TemporaryDirectory() as td:
            rc, _, _ = self._roda(td, plano, dados)
            self.assertEqual(rc, 0)
            self.assertFalse((Path(td).parent / "fora").exists())
            self.assertFalse((Path(td) / "fora").exists())

    def test_arquivo_sem_o_membro_falha(self):
        gl = _zip({"README": b"x"})
        plano, dados = self._plano()
        plano[0].update(kind="zip", sha256=hashlib.sha256(gl).hexdigest())
        dados["u://gl"] = gl
        with tempfile.TemporaryDirectory() as td:
            rc, saida, _ = self._roda(td, plano, dados)
            self.assertEqual(rc, 2)
            self.assertIn("gitleaks", "\n".join(saida))

    def test_semgrep_vai_para_venv_com_versao_fixa(self):
        plano, dados = self._plano()
        with tempfile.TemporaryDirectory() as td:
            rc, _, chamadas = self._roda(td, plano, dados)
            self.assertEqual(rc, 0)
            juntas = [" ".join(c) for c in chamadas]
            self.assertTrue(any("-m venv" in c for c in juntas), juntas)
            self.assertTrue(any(f"semgrep=={s.SEMGREP_VERSION}" in c for c in juntas), juntas)
            self.assertTrue(any("--validate" in c and "p/default" in c for c in juntas), juntas)

    def test_pip_falhando_da_erro_mas_pack_falhando_so_avisa(self):
        plano, dados = self._plano()

        def pip_falha(cmd, **_):
            ruim = any("pip" in str(c) for c in cmd) and any("semgrep==" in str(c) for c in cmd)
            return subprocess.CompletedProcess(cmd, 1 if ruim else 0, "", "")

        def pack_falha(cmd, **_):
            ruim = any("--validate" in str(c) for c in cmd)
            return subprocess.CompletedProcess(cmd, 1 if ruim else 0, "", "")

        with tempfile.TemporaryDirectory() as td:
            rc, _, _ = self._roda(td, plano, dados, run=pip_falha)
            self.assertEqual(rc, 2)
        with tempfile.TemporaryDirectory() as td:
            rc, saida, _ = self._roda(td, plano, dados, run=pack_falha)
            self.assertEqual(rc, 0)
            self.assertIn("aviso", "\n".join(saida))

    def test_sem_semgrep_pula_o_venv(self):
        plano, dados = self._plano()
        with tempfile.TemporaryDirectory() as td:
            rc, _, chamadas = self._roda(td, plano, dados, with_semgrep=False)
            self.assertEqual(rc, 0)
            self.assertEqual(chamadas, [])


class TestCli(unittest.TestCase):
    def test_opcao_aparece_na_ajuda(self):
        r = subprocess.run([sys.executable, "-B", str(RAIZ / "secscan.py"), "--help"],
                           capture_output=True, text=True, encoding="utf-8")
        self.assertIn("--install-tools", r.stdout)

    def test_aviso_de_ferramenta_ausente_cita_a_opcao(self):
        texto = (RAIZ / "secscan.py").read_text(encoding="utf-8")
        self.assertGreaterEqual(len(re.findall(r"--install-tools", texto)), 4)


if __name__ == "__main__":
    unittest.main()
