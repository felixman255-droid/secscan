# Changelog

## 1.3.0 (2026-12-16)

### Adicionado

- **`secscan --install-tools`**: baixa gitleaks, osv-scanner e trivy (versões fixas, SHA-256
  conferido antes de gravar) e instala o semgrep num venv isolado, na pasta de `--home`. É o
  caminho para quem instalou pelo PyPI, que traz só o `secscan.py`. As mensagens de ferramenta
  ausente passam a apontar para ela.
- Teste que compara a tabela de versões e hashes com `install.sh` e `install.ps1`.

## 1.2.1 (2026-12-15)

### Adicionado

- **Pacote no PyPI** como `secscan-kit` (`pipx install secscan-kit`), com o comando `secscan`.
  Publicação por Trusted Publishing ao criar uma release.
- Instalado por pip, os dados (`bin/`, `.venv/`, `cache/`) ficam na pasta de dados do usuário,
  não no `site-packages`. Clone e plugin não mudam.

## 1.2.0 (2026-12-13)

### Adicionado

- **Achado fundido.** O mesmo problema visto por duas ferramentas é um item só, com
  `"tools": ["bundle", "gitleaks", "semgrep"]`. A contagem no topo volta a significar
  "quantos problemas existem".
- **Categoria estável** (`category`) e **CWE/OWASP** em cada achado, com a mensagem completa
  da regra — não truncada — no `relatorio.md` e no `findings.json`.
- **`findings.json`** com schema `1.0`: severidade em inglês (`severity_en`), fingerprint,
  `complete` e `score`. É o contrato para agentes; os quatro JSONs brutos viram evidência.
- **Nota determinística 0–100** (`score.json`, grade A–F). Camada que falhou limita a nota a
  **49**: varredura incompleta não pode parecer boa. Nova flag `--fail-on-score N`.
- **Camada de bundle do cliente:** valor de `.env` dentro de `.next`/`dist`, `NEXT_PUBLIC_*`
  com segredo e JWT `service_role` no que o navegador baixa.
- **Camada de RLS do Supabase:** lê `supabase/**/*.sql` e cobra
  `enable row level security` nas tabelas criadas, além de policy `using (true)` (leitura: MÉDIA).
- **`--profile vibe`** para app gerado por IA: muda o limite para MÉDIA; bundle, compose e RLS
  já vêm ligados por padrão.
- **`--fix-dry-run`**: grava `fix.patch` com o diff das correções que o semgrep calculou, usando
  os offsets em bytes. **Nunca aplica** o patch.
- **`--selftest`**: valida binários, os quatro parsers com amostras versionadas, a nota, o
  baseline e as camadas novas — offline. Não mede qualidade de detecção; prova que a fiação
  não está quebrada.
- **`--init`**: cria `.secscanignore` e um workflow do GitHub Actions no projeto alvo, sem
  sobrescrever arquivo existente.
- **`--changed` / `--since REF`**: reporta só achados em arquivos alterados, com aviso no
  relatório quando o filtro não pôde ser aplicado.
- `--fail-on` aceita `critical`/`high`/`medium`/`low`/`never` além dos nomes em português.
- Regras estruturais de `docker-compose` (`examples/compose-rules.yml`) passam a ser
  carregadas por padrão quando há compose no projeto.
- Action composta (`action.yml`), hook de pre-commit, `SECURITY.md`, `CONTRIBUTING.md`,
  templates de issue, `docs/demo.md`, `docs/trophy-case.md` e `docs/distribution.md`.
- README em inglês (`README.md`), com o português em `README.pt-BR.md`; `SKILL.md` em inglês.

### Corrigido

- O `fix.patch` tratava o `Resolution` do trivy (uma frase) como se fosse código e gerava um
  diff que quebraria o arquivo. Agora só entra correção real de semgrep (`fix_kind == "patch"`),
  com os offsets exatos do trecho apontado.
- O `Resolution` do trivy e os campos `cwe`/`owasp` do semgrep não eram lidos.
- O progresso da varredura não repete mais "primeira execução" a cada rodada (o custo de
  baixar rulesets/checks aparece no README e no instalador).
- `changed_files` chamava o git duas vezes para o mesmo intervalo.
- A seção **Escopo** passa a declarar as exclusões das camadas de bundle e RLS.
- O `relatorio.md` usa UTF-8 com acentos de verdade; o console continua ASCII para não virar
  mojibake no Windows.

### Mudado

- `write_markdown` recebe `notes`; a assinatura antiga de cinco argumentos continua válida.
- O README deixa de prometer "quatro camadas" e passa a listar as seis.

## 1.1.2 (2026-11-28)

- **Corrigido:** no Windows PowerShell 5.1, o `install.ps1` parava com erro depois de baixar as
  ferramentas, ao pré-carregar os rulesets do semgrep. Quem teve esse erro deve rodar o
  instalador de novo.
- **Limitação conhecida:** no Windows, o semgrep falha quando a pasta `TEMP` tem um caminho longo
  (funcionou com 68 caracteres e falhou com 98). O `TEMP` padrão é curto.

## 1.1.1 (2026-11-28)

### Documentação

- README reorganizado, com banner de antes e depois, diagrama de fluxo e selos.
- Explicações longas movidas para `docs/`; `SKILL.md` fica só com as instruções do agente.
- Exemplos de relatório e de baseline gerados de um projeto fictício.
- CI passa a rodar também em Python 3.11.

## 1.1.0 (2026-11-28)

- Instalado como plugin, ferramentas, cache e relatórios ficam na pasta de dados do plugin e
  sobrevivem a atualizações.
- Nova flag `--home`, que mostra onde as ferramentas estão.

## 1.0.0 (2026-11-28)

Primeira versão numerada, instalável como plugin do Claude Code pelo marketplace do próprio
repositório.

### Recursos

- Quatro camadas num relatório só: segredos (gitleaks), dependências (osv-scanner), código
  (semgrep) e infraestrutura (trivy).
- Relatório em Markdown e SARIF, baseline `.secscanignore`, `--exclude-rule` e seção **Escopo**.

### Correções feitas antes desta versão

- Exclusões deixavam de ver segredos em `.github/`, em arquivos como `distance.py` e em projetos
  sob uma pasta chamada `build`.
- O baseline podia transferir a aceitação de um achado para outro segredo.

**Quem tem um `.secscanignore` anterior a estas correções precisa gravá-lo de novo**, porque a
identidade dos achados de segredos e de código mudou.
