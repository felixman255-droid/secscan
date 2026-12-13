<div align="center">

# secscan

### Um comando. Seis camadas. Um relatório que diz o que corrigir primeiro.

Procura segredos vazados, dependências vulneráveis, código perigoso, infraestrutura insegura,
credencial embutida no bundle do navegador e RLS faltando no Supabase — **sem mandar seu código
para lugar nenhum**.

[![testes](https://github.com/felixman255-droid/secscan/actions/workflows/test.yml/badge.svg)](https://github.com/felixman255-droid/secscan/actions/workflows/test.yml)
![Windows, Linux e macOS](https://img.shields.io/badge/testado_em-Windows_%7C_Linux_%7C_macOS-0078d4)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white)
[![Plugin do Claude Code](https://img.shields.io/badge/Claude_Code-plugin-d97757)](#instalação-rápida)
[![Licença: MIT](https://img.shields.io/badge/license-MIT-f4c430)](LICENSE)

[English](README.md) · [Instalar](#instalação-rápida) · [Usar](#uso-pela-linha-de-comando) · [Limites](docs/limites.md)

</div>

**A promessa é estreita e é o ponto inteiro:** o secscan nunca reporta "limpo" quando uma camada
não rodou. Se um parser quebra, uma ferramenta estoura o tempo ou um ruleset não carrega, a camada
aparece como `FALHOU` e o processo sai com `2`. Varredura que devolve zero achados em silêncio é
pior do que não varrer.

| | |
|---|---|
| **Determinístico** | Mesmo repo, mesmas ferramentas, mesmos achados. Sem modelo no meio, sem token, sem variação. |
| **Local** | Código e segredo não saem da máquina. A única chamada de rede da varredura é o osv-scanner enviando nome e versão dos pacotes à API do OSV (`--no-deps` desliga). semgrep com `--metrics off`; trivy usa os checks embutidos no binário. |
| **Fail-closed** | Saída `2` significa incompleta. O CI reprova. O relatório avisa antes de qualquer achado. |
| **Para agentes** | `findings.json` com schema estável, fingerprint e `complete: false` quando uma camada falhou. |

## Camadas

| Camada | Ferramenta | Pega o quê |
|---|---|---|
| Segredos | [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 | token, chave de API, senha commitada — working tree **e** histórico do git |
| Dependências | [osv-scanner](https://github.com/google/osv-scanner) 2.7.1 | CVE em biblioteca de terceiros, com CVSS e versão corrigida |
| Código (SAST) | [semgrep](https://semgrep.dev) 1.187 | injeção SQL, `eval`, `shell=True`, cripto fraca, XSS e regras de compose |
| Infraestrutura | [trivy](https://trivy.dev) 0.76.2 | Dockerfile / k8s / Terraform inseguros: root, sem healthcheck |
| Bundle do cliente | embutida | valor de servidor dentro de `.next`/`dist`, `NEXT_PUBLIC_*` com segredo, JWT `service_role` no navegador |
| RLS do Supabase | embutida | tabela criada por migration sem `enable row level security`, policy com `using (true)` |

Todas gratuitas e com versão fixa. Os binários são conferidos contra o SHA-256 oficial antes do
primeiro uso. As camadas de bundle e RLS são Python puro: sem rede, sem binário extra.

## Instalação rápida

**Windows** (sem WSL, sem Docker)

```powershell
git clone https://github.com/felixman255-droid/secscan.git
cd secscan
powershell -ExecutionPolicy Bypass -File install.ps1
```

**Linux / macOS**

```bash
git clone https://github.com/felixman255-droid/secscan.git
cd secscan
bash install.sh
```

**Como plugin do Claude Code** (2.1.275+)

```text
/plugin install secscan --marketplace felixman255-droid/secscan
```

Rodar o instalador uma vez dentro da pasta do plugin. Mais em [instalação](docs/instalacao.md).

**Prove que a instalação funciona antes de confiar numa varredura** — offline, cerca de um segundo:

```bash
./secscan.sh --selftest
# 12/12 passos ok
```

O `--selftest` alimenta os parsers com amostras reais versionadas, confere cada binário, a nota e
a ida e volta do baseline. Não mede qualidade de detecção; prova que a fiação não está quebrada —
que é exatamente o defeito que produz um falso "limpo".

## Uso pela linha de comando

```bash
./secscan.sh                             # pasta atual
./secscan.sh ../meu-projeto              # pasta específica
./secscan.sh ../meu-projeto --history    # inclui o histórico do git
./secscan.sh ../meu-projeto --changed    # só arquivos alterados desde o HEAD
./secscan.sh ../meu-projeto --since origin/main
./secscan.sh . --profile vibe            # app gerado por IA: reprova em média
```

```powershell
& ".\secscan.cmd" "..\meu-projeto"
```

| Flag | Efeito |
|---|---|
| `--out DIR` | pasta de saída (padrão `security-report`) |
| `--history` | gitleaks varre o histórico **além** do working tree |
| `--changed` / `--since REF` | só achados em arquivos alterados (git) |
| `--baseline ARQ` | achados aceitos (padrão `<alvo>/.secscanignore`) |
| `--write-baseline` | grava o baseline com os achados atuais e encerra |
| `--fail-on NÍVEL` | `critica`, `alta` (padrão), `media`, `baixa`, `nunca`; aceita `critical`/`high`/... |
| `--fail-on-score N` | sai com `1` quando a nota 0–100 ficar abaixo de `N` |
| `--profile vibe` | reprova em média (bundle, RLS e regras de compose já vêm ligados) |
| `--fix-dry-run` | grava `fix.patch` com as correções do semgrep; nunca aplica |
| `--selftest` | verifica binários e parsers offline e encerra |
| `--init` | cria `.secscanignore` e workflow do GitHub Actions no alvo |
| `--semgrep-config p/...` | troca o [ruleset](docs/rulesets.md); lista separada por vírgula |
| `--exclude-rule ID` | desliga uma regra; o relatório declara a exclusão e a contagem |
| `--reveal-secrets` | não redige segredos no JSON (necessário para revogar credencial) |
| `--no-secrets` `--no-deps` `--no-sast` `--no-iac` `--no-bundle` `--no-rls` | pula uma camada |
| `--keep N` | quantos relatórios manter (padrão 20; `0` = todos) |
| `--home` | mostra onde ficam as ferramentas |
| `-v` | mostra a saída das ferramentas |

| Código de saída | Significado |
|---|---|
| `0` | nada na severidade de `--fail-on` ou acima |
| `1` | achado na severidade de `--fail-on` (ou nota abaixo de `--fail-on-score`) |
| `2` | **alguma ferramenta falhou: varredura incompleta** |

## Saída

Cada execução grava em `security-report/<timestamp>/`:

| Arquivo | Para |
|---|---|
| `relatorio.md` | humanos: camadas, escopo, resumo, achados, mensagem completa, CWE/OWASP, correção |
| `findings.json` | agentes: schema estável (`schema_version: "1.0"`), achados fundidos, `complete`, `score` |
| `score.json` | CI e badge: `{score, grade, complete, threshold}` |
| `secscan.sarif` | GitHub code scanning, GitLab, Azure DevOps |
| `fix.patch` | opcional: diff unificado das correções (`--fix-dry-run`) |
| `gitleaks.json`, `osv.json`, `semgrep.json`, `trivy.json` | evidência bruta |

O mesmo problema visto por duas ferramentas é **um** item. Um JWT apontado pelo gitleaks, pelo
semgrep e pela camada de bundle aparece uma vez, com `"tools": ["bundle", "gitleaks", "semgrep"]`
— sem isso o número no topo deixa de significar "quantos problemas existem".

### Nota

`nota = 100 - 25×crítica - 10×alta - 3×média - 1×baixa`. Determinística, sem modelo. Camada que
falhou limita a nota a 49: varredura incompleta não pode parecer boa.

| Conceito | Nota |
|---|---|
| A | 90–100 |
| B | 80–89 |
| C | 70–79 |
| D | 60–69 |
| F | 0–59 |

Badge de README (endpoint do shields.io):

```markdown
![secscan](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/USER/REPO/main/secscan-badge.json)
```

Gere o `secscan-badge.json` a partir do `score.json` no CI — modelo em
[examples/badge.json](examples/badge.json).

## CI

Action composta pronta:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v5
    with: { fetch-depth: 0 }        # --history precisa disso
  - uses: felixman255-droid/secscan@main
    id: secscan
    with:
      fail-on: high                  # aceita português também
      fail-on-score: 70
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: ${{ steps.secscan.outputs.sarif }}
```

O `--init` grava um workflow completo (com upload de SARIF) no projeto alvo. Também há
[hook do pre-commit](.pre-commit-hooks.yaml) que varre só os arquivos alterados.

## O que ele não faz

- **Sem verificação por LLM.** Achado não é ranqueado por modelo nem provado explorável. É uma
  troca deliberada: determinístico e privado vale mais que fluente e inverificável. Se quiser um
  modelo raciocinando sobre os achados, entregue o `findings.json` a ele.
- **Sem exploit, sem varredura de rede.** É análise estática do seu próprio código.
- **`docker-compose` não passa pelo trivy.** O trivy 0.76 não escaneia compose; o secscan traz
  regras estruturais do semgrep para `privileged`, `docker.sock`, `host network` e `user: root`.
  Elas não resolvem âncora nem `extends`.
- **Sem taint tracking profundo.** Rulesets da comunidade do semgrep, não Semgrep Pro nem CodeQL.
  Para prova de fluxo de dados, rode esses também.
- **Sem build, não há bundle.** A camada lê `.env` e procura em `.next`/`dist`; sem saída de build
  ela só vê literal de variável pública no fonte.

Lista completa: [limites](docs/limites.md).

## Silenciar ruído: quatro níveis

| Nível | Mecanismo | Alcance | Aparece no relatório |
|---|---|---|---|
| 1. Linha | `# nosemgrep: <id>` | um ponto do código | não |
| 2. Caminho | `.semgrepignore` | diretórios, no semgrep | aviso em **Escopo** |
| 3. Regra | `--exclude-rule <id>` | uma regra no projeto todo | **Regras desativadas**, com a contagem |
| 4. Achado | `.secscanignore` (baseline) | um achado julgado | **Aceitos por baseline** |

O fingerprint não inclui o número da linha, então mover código não ressuscita achado. Leia
[baseline e supressão](docs/baseline-e-supressao.md) antes de aceitar qualquer coisa.

## Documentação

| Página | Conteúdo |
|---|---|
| [Instalação](docs/instalacao.md) | verificação de hashes, uso offline, compatibilidade com agentes |
| [Baseline e supressão](docs/baseline-e-supressao.md) | fingerprint, os três baldes da triagem, primeira execução |
| [Rulesets](docs/rulesets.md) | stacks detectadas, troca de ruleset, docker-compose |
| [Limites](docs/limites.md) | o que não é coberto, severidades, dados sensíveis |
| [Desenvolvimento](docs/desenvolvimento.md) | testes, contrato do projeto, saídas, CI |
| [Armadilhas](docs/armadilhas.md) | o que não regredir no código |
| [Demo](docs/demo.md) | roteiro de gravação de 40 segundos |
| [Casos reproduzíveis](docs/trophy-case.md) | seis exemplos com a saída exata (em inglês) |
| [Distribuição](docs/distribution.md) | onde o secscan está listado e como adicionar |

## Uso autorizado

Para auditar código que é seu ou que você tem autorização escrita para testar. Testar sistema de
terceiros sem permissão é crime no Brasil (Lei 12.737/2012) e na maioria das jurisdições.

## Licença

MIT. Veja [LICENSE](LICENSE).
