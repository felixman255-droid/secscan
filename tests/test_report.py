"""Deduplicacao, nota, JSON para agentes, camada de bundle e modo --since.

Funcoes puras: nenhuma delas chama binario externo. O que os testes guardam e
o contrato do relatorio, que e o produto da skill.
"""
import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import secscan as s  # noqa: E402


def F(**kw):
    base = {
        "tool": "semgrep", "rule": "regra", "sev": "ALTA", "title": "titulo",
        "path": "a.py", "line": 1, "detail": "", "pkg": None, "snippet": None,
        "fix": None, "cwe": None, "owasp": None, "message": "titulo",
        "category": None,
    }
    base.update(kw)
    return base


class Categoria(unittest.TestCase):
    def test_segredo_nas_duas_ferramentas(self):
        self.assertEqual(s.categorize(F(tool="gitleaks", rule="jwt")), "secret")
        self.assertEqual(s.categorize(F(rule="generic.secrets.detected-jwt-token")), "secret")

    def test_sqli_nao_vira_comando(self):
        f = F(rule="python.lang.security.audit.formatted-sql-query",
              message="Avoiding SQL string concatenation: untrusted input")
        self.assertEqual(s.categorize(f), "sqli")

    def test_root_de_container_nas_duas_ferramentas(self):
        self.assertEqual(s.categorize(F(tool="trivy", rule="DS-0002")), "container-user")
        self.assertEqual(s.categorize(
            F(rule="dockerfile.security.missing-user.missing-user")), "container-user")

    def test_healthcheck_nao_se_mistura_com_root(self):
        self.assertEqual(s.categorize(F(tool="trivy", rule="DS-0026",
                                       message="No HEALTHCHECK defined")),
                         "container-healthcheck")

    def test_dependencia_tem_categoria_propria(self):
        self.assertEqual(s.categorize(F(tool="osv-scanner", rule="PYSEC-1")), "dependency")


class Merge(unittest.TestCase):
    def test_jwt_duplicado_entre_gitleaks_e_semgrep_vira_um(self):
        achados = [
            F(tool="gitleaks", rule="jwt", sev="CRÍTICA", path="src/x.js", line=6,
              title="Segredo exposto: jwt", message="Uncovered a JSON Web Token"),
            F(tool="semgrep", rule="detected-jwt-token", sev="ALTA", path="src/x.js",
              line=6, title="JWT token detected", cwe="CWE-321",
              message="JWT token detected", fix=None),
        ]
        out = s.merge_findings(achados)
        self.assertEqual(len(out), 1, out)
        self.assertEqual(out[0]["tools"], ["gitleaks", "semgrep"])
        self.assertEqual(out[0]["sev"], "CRÍTICA")      # a mais grave manda
        self.assertEqual(out[0]["cwe"], "CWE-321")      # herdado de quem tinha
        self.assertIn("JSON Web Token", out[0]["message"])

    def test_mesma_categoria_em_linhas_diferentes_nao_merge(self):
        out = s.merge_findings([
            F(tool="gitleaks", rule="aws", path="a.py", line=2),
            F(tool="gitleaks", rule="github-pat", path="a.py", line=9),
        ])
        self.assertEqual(len(out), 2)

    def test_sem_linha_num_dos_lados_merge_pela_categoria(self):
        out = s.merge_findings([
            F(tool="trivy", rule="DS-0002", path="Dockerfile", line=None,
              sev="ALTA", message="Image user should not be root"),
            F(tool="semgrep", rule="dockerfile.security.missing-user.missing-user",
              path="Dockerfile", line=5, sev="ALTA", message="By not specifying a USER"),
        ])
        self.assertEqual(len(out), 1, out)

    def test_categorias_diferentes_no_mesmo_arquivo_sem_linha_nao_merge(self):
        out = s.merge_findings([
            F(tool="trivy", rule="DS-0002", path="Dockerfile", line=None,
              sev="ALTA", message="Image user should not be 'root'"),
            F(tool="trivy", rule="DS-0026", path="Dockerfile", line=None,
              sev="BAIXA", message="No HEALTHCHECK defined"),
        ])
        self.assertEqual(len(out), 2)

    def test_dois_advisories_do_mesmo_manifesto_continuam_dois(self):
        out = s.merge_findings([
            F(tool="osv-scanner", rule="PYSEC-1", path="requirements.txt", line=None,
              pkg="pyyaml 5.1.0"),
            F(tool="osv-scanner", rule="PYSEC-2", path="requirements.txt", line=None,
              pkg="pyyaml 5.1.0"),
        ])
        self.assertEqual(len(out), 2)

    def test_merge_preserva_alias_de_fingerprint(self):
        a = F(tool="gitleaks", rule="jwt", sev="CRÍTICA", path="x.js", line=6)
        b = F(tool="semgrep", rule="detected-jwt-token", path="x.js", line=6)
        s.assign_fingerprints([a, b])
        out = s.merge_findings([a, b])[0]
        self.assertEqual(len(out["fps"]), 2)
        self.assertIn(a["fp"], out["fps"])
        self.assertIn(b["fp"], out["fps"])

    def test_merge_nao_perde_a_mensagem_longa(self):
        curta = F(tool="trivy", rule="DS-0002", path="Dockerfile", line=None,
                  title="DS-0002 - Image user should not be 'root'",
                  message="Image user should not be 'root'")
        longa = F(tool="semgrep", rule="dockerfile.security.missing-user.missing-user",
                  path="Dockerfile", line=5,
                  message="By not specifying a USER, a program in the container may run as "
                          "'root'. This is a security hazard. If an attacker can control a "
                          "process running as root, they may have access to the entire container.")
        out = s.merge_findings([curta, longa])[0]
        self.assertGreater(len(out["message"]), 120)
        self.assertIn("entire container", out["message"])


class Nota(unittest.TestCase):
    def test_sem_achado_e_nota_maxima(self):
        self.assertEqual(s.score_for([]), 100)
        self.assertEqual(s.grade_for(100), "A")

    def test_critica_desconta_vinte_e_cinco(self):
        self.assertEqual(s.score_for([F(sev="CRÍTICA")]), 75)
        self.assertEqual(s.grade_for(75), "C")

    def test_nota_nao_fica_negativa(self):
        self.assertEqual(s.score_for([F(sev="CRÍTICA")] * 6), 0)

    def test_camada_que_falhou_limita_a_nota(self):
        # fail-closed: varredura incompleta nunca pode parecer boa
        self.assertEqual(s.score_for([], failed=True), 49)
        self.assertFalse(s.score_is_complete(failed=True))

    def test_limite_de_saida_por_nota(self):
        self.assertEqual(s.score_exit(80, 70), 0)
        self.assertEqual(s.score_exit(60, 70), 1)
        self.assertEqual(s.score_exit(60, 0), 0)


class JsonParaAgente(unittest.TestCase):
    def test_schema_estavel_e_aceitos_separados(self):
        ativo = F(tool="gitleaks", rule="jwt", sev="CRÍTICA", path="x.js", line=6,
                  cwe="CWE-321", fix="revogue a chave", category="secret")
        aceito = F(tool="semgrep", rule="r", path="y.py", line=2)
        s.assign_fingerprints([ativo, aceito])
        meta = {"target": "/tmp/p", "name": "p", "when": "13/12/2026 19:00",
                "tools": [("gitleaks", s.STATUS_OK, "", 1.0),
                          ("semgrep", s.STATUS_FAIL, "rc=124", 30.0)],
                "history": False, "semgrepignore": False, "excluded": []}
        doc = s.build_findings_json([ativo], [aceito], meta)
        self.assertEqual(doc["schema_version"], "1.0")
        self.assertFalse(doc["complete"])
        self.assertEqual(doc["score"], 49)          # fail-closed: falha limita a nota
        self.assertEqual(len(doc["findings"]), 1)
        self.assertEqual(len(doc["accepted"]), 1)
        f = doc["findings"][0]
        for chave in ("id", "severity", "category", "file", "line", "message",
                      "cwe", "fix", "fingerprint", "tools"):
            self.assertIn(chave, f, chave)
        self.assertEqual(f["tools"], ["gitleaks"])

    def test_relatorio_mostra_cwe_e_correcao(self):
        f = F(rule="python.lang.security.audit.formatted-sql-query", sev="CRÍTICA",
              path="app.py", line=8, cwe="CWE-89",
              fix="use parametros: cur.execute('... = %s', (user,))",
              message="Avoiding SQL string concatenation " + "detalhe " * 40)
        meta = {"target": "/tmp/p", "name": "p", "when": "13/12/2026 19:00",
                "tools": [("semgrep", s.STATUS_OK, "", 1.0)], "history": False,
                "semgrepignore": False, "excluded": [], "score": 75, "grade": "C",
                "complete": True}
        with tempfile.TemporaryDirectory() as td:
            s.write_markdown([f], [], meta, {"CRÍTICA": 1}, Path(td), [])
            texto = (Path(td) / "relatorio.md").read_text(encoding="utf-8")
        self.assertIn("CWE-89", texto)
        self.assertIn("cur.execute", texto)
        self.assertIn("detalhe detalhe detalhe", texto)   # mensagem inteira, sem "..."
        self.assertIn("75/100", texto)


class Bundle(unittest.TestCase):
    def _projeto(self, td):
        p = Path(td)
        (p / ".env").write_text(
            "SUPABASE_SERVICE_ROLE_KEY=segredo-real-1234567890abcdef\n"
            "PUBLIC_SITE_URL=https://exemplo.test\n", encoding="utf-8")
        (p / ".next" / "static" / "chunks").mkdir(parents=True)
        (p / ".next" / "static" / "chunks" / "app.js").write_text(
            'const k="segredo-real-1234567890abcdef";', encoding="utf-8")
        return p

    def test_valor_de_env_no_bundle_do_cliente(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._projeto(td)
            achados, status, msg, _ = s.scan_bundle(p, p, False)
        self.assertEqual(status, s.STATUS_OK, msg)
        self.assertTrue(achados, msg)
        self.assertTrue(any(a["category"] == "secret" for a in achados))
        self.assertTrue(any(".next" in a["path"] for a in achados))

    def test_variavel_publica_com_valor_secreto_no_fonte(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "src").mkdir()
            (p / "src" / "client.js").write_text(
                'export const NEXT_PUBLIC_API_KEY = "sk_live_abcdefghijklmnop";\n',
                encoding="utf-8")
            achados, status, msg, _ = s.scan_bundle(p, p, False)
        self.assertEqual(status, s.STATUS_OK, msg)
        self.assertTrue(any("NEXT_PUBLIC_API_KEY" in a["title"] for a in achados), achados)

    def test_service_role_num_jwt_do_cliente(self):
        payload = base64.urlsafe_b64encode(b'{"role":"service_role"}').decode().rstrip("=")
        jwt = f"eyJhbGciOiJIUzI1NiJ9.{payload}.assinatura"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "src").mkdir()
            (p / "src" / "db.js").write_text(f'const k = "{jwt}";', encoding="utf-8")
            achados, status, msg, _ = s.scan_bundle(p, p, False)
        self.assertEqual(status, s.STATUS_OK, msg)
        self.assertTrue(any("service_role" in a["title"].lower() for a in achados), achados)

    def test_placeholder_nao_vira_achado(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / ".env").write_text("API_KEY=changeme\n", encoding="utf-8")
            (p / ".next" / "static").mkdir(parents=True)
            (p / ".next" / "static" / "a.js").write_text("const k='changeme';", encoding="utf-8")
            achados, _, _, _ = s.scan_bundle(p, p, False)
        self.assertEqual(achados, [])


CHAVE_A = "Qw7eRt9yUi2oPa4sDf6gHj8kLz1xCv3b"
CHAVE_B = "Mn5bVc7xZa9sDf2gHj4kLq6wEr8tYu1i"
SERVICE_ROLE = "eyJhbGciOiJIUzI1NiJ9." + base64.urlsafe_b64encode(
    b'{"role":"service_role"}').decode().rstrip("=") + ".assinatura"


def _bundle(arquivos, env=""):
    """Roda a camada e devolve os achados como o relatorio os ve (fundidos)."""
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        (p / ".env").write_text(env, encoding="utf-8")
        for nome, texto in arquivos.items():
            (p / nome).parent.mkdir(parents=True, exist_ok=True)
            (p / nome).write_text(texto, encoding="utf-8")
        achados = s.scan_bundle(p, p, False)[0]
    return s.merge_findings(s.assign_fingerprints(s.dedupe(achados)))


class BundleIdentidade(unittest.TestCase):
    """Um arquivo, mais de um segredo: nenhum pode engolir o outro."""

    ENV = f"ALPHA_SECRET={CHAVE_A}\nBETA_TOKEN={CHAVE_B}\n"

    def test_duas_variaveis_no_mesmo_arquivo_sao_dois_achados(self):
        r = _bundle({"dist/assets/a.js": f'a="{CHAVE_A}",b="{CHAVE_B}"'}, self.ENV)
        titulos = " ".join(a["title"] for a in r)
        self.assertEqual(len(r), 2, titulos)
        self.assertIn("ALPHA_SECRET", titulos)
        self.assertIn("BETA_TOKEN", titulos)

    def test_aceitar_uma_variavel_nao_aceita_outra(self):
        so_a = _bundle({"dist/assets/a.js": f'a="{CHAVE_A}"'}, self.ENV)
        so_b = _bundle({"dist/assets/a.js": f'b="{CHAVE_B}"'}, self.ENV)
        self.assertFalse(set(so_a[0]["fps"]) & set(so_b[0]["fps"]))

    def test_service_role_nao_some_dentro_de_outro_achado(self):
        r = _bundle({"dist/assets/a.js": f'a="{CHAVE_A}",j="{SERVICE_ROLE}"'}, self.ENV)
        self.assertEqual(sorted(a["rule"] for a in r),
                         ["bundle-server-env", "bundle-service-role"])


class BundleSemContagemDupla(unittest.TestCase):
    def test_service_role_do_env_no_bundle_e_um_achado_so(self):
        r = _bundle({"dist/assets/a.js": f'j="{SERVICE_ROLE}"'},
                    f"SUPABASE_SERVICE_ROLE_KEY={SERVICE_ROLE}\n")
        self.assertEqual([a["rule"] for a in r], ["bundle-service-role"])


class BundlePrecisao(unittest.TestCase):
    def test_valor_que_nao_e_segredo_nao_vira_achado(self):
        env = ("ORDER_NOTIFICATION_TO=pedidos@loja-exemplo.pt\n"
               "PAYMENT_PROVIDER=ifthenpay\n"
               "SITE_ORIGIN=https://www.loja-exemplo.pt\n"
               "NEXTAUTH_URL=https://www.loja-exemplo.pt/api/auth\n")
        js = ('"pedidos@loja-exemplo.pt";"ifthenpay";"https://www.loja-exemplo.pt";'
              '"https://www.loja-exemplo.pt/api/auth"')
        self.assertEqual(_bundle({"dist/assets/a.js": js}, env), [])

    def test_segredo_com_nome_neutro_ainda_e_achado(self):
        env = f"VALOR_DO_PARCEIRO={CHAVE_A}\nDB_DSN=postgres://app:s3nhaF0rte@db.exemplo.pt/loja\n"
        js = f'"{CHAVE_A}";"postgres://app:s3nhaF0rte@db.exemplo.pt/loja"'
        self.assertEqual(len(_bundle({"dist/assets/a.js": js}, env)), 2)

    def test_codigo_de_servidor_do_next_nao_vai_para_o_navegador(self):
        r = _bundle({".next/server/app/page.js": f'k="{CHAVE_A}";j="{SERVICE_ROLE}"'},
                    f"ALPHA_SECRET={CHAVE_A}\n")
        self.assertEqual(r, [])

    def test_html_e_rsc_pre_renderizados_vao_para_o_navegador(self):
        r = _bundle({".next/server/app/index.html": f"<p>{CHAVE_A}</p>",
                     ".next/server/app/index.rsc": f'0:"{CHAVE_A}"'},
                    f"ALPHA_SECRET={CHAVE_A}\n")
        self.assertEqual(len(r), 2, r)


class VariavelPublicaNoEnv(unittest.TestCase):
    def test_segredo_com_prefixo_publico_no_env(self):
        r = _bundle({}, "A=1\nNEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_abcdefghijklmnop\n")
        r += _bundle({"src/a.js": "x"},
                     "A=1\nNEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_abcdefghijklmnop\n")
        self.assertEqual({(a["rule"], a["path"], a["line"]) for a in r},
                         {("bundle-public-env", ".env", 2)})
        self.assertEqual(len(r), 2)

    def test_chave_publica_por_desenho_nao_e_achado(self):
        env = ("NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_abcdefghijklmnop\n"
               "NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.assinatura\n"
               "NEXT_PUBLIC_FIREBASE_API_KEY=AIzaSyA1234567890abcdefghijklmnopqrstu\n"
               "NEXT_PUBLIC_AUTH_URL=https://loja-exemplo.pt/auth\n")
        fonte = 'const NEXT_PUBLIC_SUPABASE_ANON_KEY = "sb_publishable_abcdefghijklmnop";'
        self.assertEqual(_bundle({"src/a.js": fonte}, env), [])


class Rls(unittest.TestCase):
    def _fundidos(self, sql):
        with tempfile.TemporaryDirectory() as td:
            achados = s.scan_rls(self._proj(td, sql), Path(td), False)[0]
        return s.merge_findings(s.assign_fingerprints(s.dedupe(achados)))

    def test_duas_tabelas_na_mesma_migration_sao_dois_achados(self):
        r = self._fundidos("create table public.a (id uuid);\ncreate table public.b (id uuid);\n")
        self.assertEqual(len(r), 2, r)
        self.assertFalse(set(r[0]["fps"]) & set(r[1]["fps"]))

    def test_rls_ligado_por_laco_em_bloco_do(self):
        r = self._fundidos(
            "create table public.c1 (id uuid);\ncreate table public.c2 (id uuid);\n"
            "create table public.fora (id uuid);\n"
            "do $$ declare t text; begin foreach t in array array['c1','c2'] loop\n"
            "  execute format('alter table public.%I enable row level security',t);\n"
            "end loop; end $$;\n")
        self.assertEqual([a["title"].split()[1] for a in r], ["fora"])

    def test_laco_que_nao_liga_rls_nao_cobre_a_tabela(self):
        r = self._fundidos(
            "create table public.a (id uuid);\ncreate table public.b (id uuid);\n"
            "do $$ declare t text; begin\n"
            "  foreach t in array array['b'] loop execute format('grant select on public.%I to anon',t); end loop;\n"
            "  foreach t in array array['a'] loop execute format('alter table public.%I enable row level security',t); end loop;\n"
            "end $$;\n")
        self.assertEqual([a["title"].split()[1] for a in r], ["b"])

    def test_leitura_publica_e_media_e_escrita_continua_alta(self):
        r = self._fundidos(
            "create table public.cat (id uuid);\n"
            "alter table public.cat enable row level security;\n"
            "create policy le on public.cat for select to anon using (true);\n"
            "create policy grava on public.cat for all to anon using (true);\n")
        self.assertEqual(sorted(a["sev"] for a in r), ["ALTA", "MÉDIA"])

    def test_using_true_de_outra_policy_nao_vaza_para_a_anterior(self):
        r = self._fundidos(
            "create policy dono on public.x for all using (auth.uid() = user_id);\n"
            "create policy le on public.y for select using (true);\n")
        self.assertEqual(len(r), 1, r)
        self.assertIn(" y ", r[0]["title"] + " ")

    def _proj(self, td, sql):
        p = Path(td)
        d = p / "supabase" / "migrations"
        d.mkdir(parents=True)
        (d / "001_init.sql").write_text(sql, encoding="utf-8")
        return p

    def test_tabela_sem_rls(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._proj(td, "create table public.profiles (id uuid primary key);\n")
            achados, status, msg, _ = s.scan_rls(p, p, False)
        self.assertEqual(status, s.STATUS_OK, msg)
        self.assertEqual(len(achados), 1, achados)
        self.assertEqual(achados[0]["sev"], "ALTA")
        self.assertIn("profiles", achados[0]["title"])

    def test_tabela_com_rls_nao_e_achado(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._proj(td, "create table public.profiles (id uuid primary key);\n"
                               "alter table public.profiles enable row level security;\n")
            achados, status, _, _ = s.scan_rls(p, p, False)
        self.assertEqual(status, s.STATUS_OK)
        self.assertEqual(achados, [])

    def test_policy_permissiva(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._proj(td, """
create table public.notes (id uuid primary key);
alter table public.notes enable row level security;
create policy "qualquer um" on public.notes for all using (true);
""")
            achados, _, _, _ = s.scan_rls(p, p, False)
        self.assertTrue(any("permissiva" in a["title"].lower() for a in achados), achados)

    def test_caminho_aponta_a_migration_da_tabela(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            d = p / "supabase" / "migrations"
            d.mkdir(parents=True)
            (d / "001_users.sql").write_text(
                "create table public.users (id uuid);\n"
                "alter table public.users enable row level security;\n", encoding="utf-8")
            (d / "002_posts.sql").write_text(
                "create table public.posts (id uuid);\n", encoding="utf-8")
            achados, _, _, _ = s.scan_rls(p, p, False)
        posts = next(a for a in achados if "posts" in a["title"])
        self.assertIn("002_posts.sql", posts["path"])

    def test_rls_em_migration_posterior_vale(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            d = p / "supabase" / "migrations"
            d.mkdir(parents=True)
            (d / "001_tabela.sql").write_text(
                "create table public.t (id uuid);\n", encoding="utf-8")
            (d / "002_rls.sql").write_text(
                "alter table public.t enable row level security;\n", encoding="utf-8")
            achados, _, _, _ = s.scan_rls(p, p, False)
        self.assertEqual(achados, [])

    def test_sem_supabase_e_skip(self):
        with tempfile.TemporaryDirectory() as td:
            achados, status, msg, _ = s.scan_rls(Path(td), Path(td), False)
        self.assertEqual(status, s.STATUS_SKIP)
        self.assertEqual(achados, [])


class Patch(unittest.TestCase):
    def test_patch_troca_so_o_trecho_apontado(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            linha = 'return subprocess.run("ping " + host, shell=True)\n'
            (p / "app.py").write_text(linha, encoding="utf-8")
            ini = linha.index("True")
            f = F(tool="semgrep", path="app.py", line=1, rule="shell-true",
                  fix="False", fix_kind="patch",
                  start_offset=ini, end_offset=ini + len("True"))
            patch = s.build_fix_patch([f], p)
        self.assertIn("-return subprocess.run", patch)
        mais = [l for l in patch.splitlines()
                if l.startswith("+") and not l.startswith("+++")]
        self.assertEqual(len(mais), 1, patch)
        self.assertIn("shell=False", mais[0])
        self.assertNotIn("\r", patch)

    def test_conselho_do_trivy_nao_vira_codigo(self):
        # `Resolution` e uma frase; aplicar como se fosse o trecho casado
        # gerava um diff que quebrava o arquivo.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "Dockerfile").write_text('CMD ["python", "app.py"]\n', encoding="utf-8")
            f = F(tool="trivy", path="Dockerfile", line=1, rule="DS-0002",
                  fix="Add 'USER <non root user name>' line to the Dockerfile",
                  fix_kind="advice", start_offset=0, end_offset=1)
            patch = s.build_fix_patch([f], p)
        self.assertEqual(patch, "")

    def test_sem_offsets_nao_gera_patch(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "a.py").write_text("x = 1\n", encoding="utf-8")
            patch = s.build_fix_patch(
                [F(path="a.py", fix="y = 2", fix_kind="patch")], Path(td))
        self.assertEqual(patch, "")


class Init(unittest.TestCase):
    def test_cria_baseline_e_workflow(self):
        with tempfile.TemporaryDirectory() as td:
            escritos, existentes = s.run_init(Path(td))
            self.assertEqual(existentes, [])
            self.assertEqual(len(escritos), 2)
            self.assertTrue((Path(td) / ".secscanignore").is_file())
            self.assertTrue((Path(td) / ".github" / "workflows" / "secscan.yml").is_file())

    def test_nao_sobrescreve_arquivo_existente(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / ".secscanignore").write_text("meu baseline\n", encoding="utf-8")
            escritos, existentes = s.run_init(p)
            self.assertEqual(len(existentes), 1)
            self.assertEqual((p / ".secscanignore").read_text(encoding="utf-8"),
                             "meu baseline\n")
            self.assertEqual(len(escritos), 1)

    def test_baseline_copiado_nao_traz_achado_de_exemplo(self):
        with tempfile.TemporaryDirectory() as td:
            s.run_init(Path(td))
            achados = s.load_baseline(Path(td) / ".secscanignore")
        self.assertEqual(achados, set())


class Tabela(unittest.TestCase):
    def test_patch_do_semgrep_nao_vira_correcao_na_tabela(self):
        f = F(fix="False", fix_kind="patch", title="shell=True")
        meta = {"target": "/tmp/p", "name": "p", "when": "x", "tools": [],
                "history": False, "semgrepignore": False, "excluded": []}
        with tempfile.TemporaryDirectory() as td:
            s.write_markdown([f], [], meta, {}, Path(td), [])
            texto = (Path(td) / "relatorio.md").read_text(encoding="utf-8")
        achados = texto.split("## Achados", 1)[1]
        linha = next(l for l in achados.splitlines() if l.startswith("| ALTA |"))
        self.assertNotIn("False", linha)
        self.assertIn("fix.patch", texto)

    def test_tabela_mostra_todas_as_ferramentas_do_achado_fundido(self):
        f = F(tool="gitleaks", tools=["bundle", "gitleaks", "semgrep"])
        meta = {"target": "/tmp/p", "name": "p", "when": "x", "tools": [],
                "history": False, "semgrepignore": False, "excluded": []}
        with tempfile.TemporaryDirectory() as td:
            s.write_markdown([f], [], meta, {}, Path(td), [])
            texto = (Path(td) / "relatorio.md").read_text(encoding="utf-8")
        self.assertIn("bundle, gitleaks, semgrep", texto)

    def test_correcao_multilinha_nao_quebra_a_tabela(self):
        f = F(fix="ALTER TABLE t ENABLE ROW LEVEL SECURITY;\n-- depois: policy",
              fix_kind="advice")
        meta = {"target": "/tmp/p", "name": "p", "when": "x", "tools": [],
                "history": False, "semgrepignore": False, "excluded": []}
        with tempfile.TemporaryDirectory() as td:
            s.write_markdown([f], [], meta, {}, Path(td), [])
            texto = (Path(td) / "relatorio.md").read_text(encoding="utf-8")
        achados = texto.split("## Achados", 1)[1]
        linha = next(l for l in achados.splitlines() if l.startswith("| ALTA |"))
        self.assertIn("ALTER TABLE t ENABLE ROW LEVEL SECURITY; -- depois: policy", linha)
        self.assertIn("```sql", texto)


class Cabecalho(unittest.TestCase):
    def _texto(self, tools):
        meta = {"target": "/tmp/p", "name": "p", "when": "x", "tools": tools,
                "history": False, "semgrepignore": False, "excluded": []}
        with tempfile.TemporaryDirectory() as td:
            s.write_markdown([], [], meta, {}, Path(td), [])
            return (Path(td) / "relatorio.md").read_text(encoding="utf-8")

    def test_ferramentas_lista_so_quem_rodou(self):
        texto = self._texto([("semgrep", s.STATUS_OK, "", 1.0),
                             ("rls", s.STATUS_OK, "", 0.0),
                             ("gitleaks", s.STATUS_FAIL, "sem relatorio", 0.2)])
        linha = next(l for l in texto.splitlines() if l.startswith("**Ferramentas:**"))
        self.assertIn("semgrep (SAST)", linha)
        self.assertIn("rls (RLS do Supabase)", linha)
        self.assertNotIn("gitleaks", linha)

    def test_nenhuma_camada_rodou_nao_disfarca_a_nota(self):
        texto = self._texto([("gitleaks", s.STATUS_SKIP, "desligado", 0.0)])
        linha = next(l for l in texto.splitlines() if l.startswith("**Ferramentas:**"))
        self.assertIn("nenhuma camada rodou", linha)


class Alterados(unittest.TestCase):
    def test_so_arquivos_alterados_sobrevivem(self):
        achados = [
            F(tool="gitleaks", rule="jwt", path="mudou.js", line=1),
            F(tool="gitleaks", rule="aws", path="parado.js", line=2),
            F(tool="osv-scanner", rule="PYSEC-1", path="requirements.txt", line=None),
        ]
        out = s.filter_changed(achados, {"mudou.js"})
        self.assertEqual([f["path"] for f in out], ["mudou.js"])

    def test_manifesto_alterado_mantem_as_dependencias(self):
        achados = [F(tool="osv-scanner", rule="PYSEC-1", path="requirements.txt",
                     line=None)]
        self.assertEqual(len(s.filter_changed(achados, {"requirements.txt"})), 1)

    def test_sem_lista_de_alterados_nao_filtra(self):
        achados = [F(path="a.py")]
        self.assertEqual(s.filter_changed(achados, None), achados)


if __name__ == "__main__":
    unittest.main()
