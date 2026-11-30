# RetentionLock Guard

[![CI / release](https://github.com/felipewatter/retentionlock-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/retentionlock-guard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/felipewatter/retentionlock-guard)](https://github.com/felipewatter/retentionlock-guard/releases)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue) [![MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Auditoria offline de resiliência de dados, retenção fixa S3 Object Lock e independência de réplicas para segurança operacional e DevSecOps.**

[English documentation](README.en.md) · [Arquitetura](docs/ARCHITECTURE.md) · [Schema](docs/SCHEMA.md) · [Regras](docs/RULES.md) · [Modelo de ameaças](docs/THREAT_MODEL.md) · [Runbook](docs/OPERATIONS.md) · [Validação](docs/VALIDATION.md)

> Escopo: analisador de evidências normalizadas fornecidas pelo operador, não um scanner AWS, coletor de credenciais, prova de recuperabilidade nem certificação de conformidade. Não acessa a rede ou modifica backups. Não infere permissões IAM efetivas. Dados de exemplo são sintéticos.

## 1. Problema operacional

Um bucket com Object Lock habilitado não garante que cada versão necessária à recuperação tenha retenção suficiente. Um delete marker pode ocultar a versão atual sem eliminar versões protegidas. Governance admite exceções privilegiadas; Compliance tem garantias de retenção mais fortes. A perda da chave KMS pode tornar dados imutáveis ilegíveis. Finalmente, duas cópias na mesma conta ou região podem compartilhar um domínio de falha.

Este projeto avalia a janela de recuperação restante, correlaciona inventário e manifesto confiável, classifica regressões e calcula quantas cópias podem ser selecionadas com contas **e** regiões distintas. A política é mantida separadamente do snapshot. Ao contrário de um teste de restauração de arquivos, a análise trata metadados e dependências de recuperação, não o conteúdo dos backups.

## 2. Recursos

| Controle | Implementação |
|---|---|
| Retenção fixa | Exige COMPLIANCE por versão até `as_of + horizon_days` |
| Legal hold | Não substitui retenção fixa; sua remoção pode ser autorizada |
| Event hold | Estado ativo ou desconhecido exclui a versão; sem simular retenção variável |
| Inventário | Falha conservadora se incompleto, futuro ou antigo |
| Manifesto | SHA-256 declarado deve corresponder ao digest esperado do objeto lógico |
| Versionamento | Distingue delete markers e versões históricas recuperáveis no modelo |
| Criptografia | SSE-S3 ou SSE-KMS com chave declarada habilitada; exclui chave pendente de exclusão |
| Domínios de falha | Matching bipartido máximo por conta e região; retorna testemunhas |
| Chaves compartilhadas | Exclui candidatos que compartilham identificador de chave KMS entre domínios elegíveis |
| Configuração | Verifica buckets aprovados, retenção padrão, versionamento, evidência de bypass |
| Comparação | Novos, persistentes, resolvidos, perda de capacidade e enfraquecimento de retenção |
| Relatórios | JSON determinístico com instante fixo ou SARIF 2.1.0 sem localização de código |
| Gate | Exit codes 0, 1 e 2; limiar de severidade configurável |
| Validação | Campos estritos, limites de entrada, rejeição de duplicatas, datas UTC e enums |

## 3. Instalação e início rápido

Requer Python 3.11 ou superior, sem dependências de execução. A instalação pode baixar ferramentas de build; a CLI não usa rede.

```bash
git clone https://github.com/felipewatter/retentionlock-guard.git
cd retentionlock-guard
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
retentionlock --version
```

Exemplo histórico com data fixa para reprodução:

```bash
retentionlock audit --policy examples/policy.json --snapshot examples/healthy.json --as-of 2026-11-30T13:00:00Z
retentionlock compare --policy examples/policy.json --baseline examples/healthy.json --snapshot examples/regression.json --as-of 2026-11-30T13:00:00Z
```

O primeiro comando retorna 0, duas cópias independentes e nenhum achado. O segundo retorna 1, uma cópia e oito achados novos, incluindo inconsistência de retenção Compliance antes do vencimento. O cenário representa evidência contraditória ou regressão simulada, **não** afirma que a AWS permita reduzir uma retenção Compliance ativa.

Para automatizar, omita `--as-of` para usar o relógio UTC do executor. Não permita que um snapshot escolha a data, a política ou o limiar de falha.

```bash
retentionlock audit --policy examples/policy.json --snapshot examples/healthy.json --as-of 2026-11-30T13:00:00Z --format sarif > report.sarif
```

| Exit code | Significado |
|---|---|
| 0 | Nenhum achado no limiar selecionado (padrão: high) |
| 1 | Achado no limiar ou acima; gate reprovado |
| 2 | Entrada inválida ou erro de I/O; não há decisão de segurança |

Use `--fail-on medium` para bloquear também delete markers. `--fail-on critical` é uma redução explícita da política operacional, não recomendado para gates de produção. O relatório SARIF não possui locais de código; a compatibilidade com importadores específicos, inclusive GitHub Code Scanning, não foi certificada.

## 4. Política e evidência

A política contém objetos lógicos identificados por IDs opacos e SHA-256 esperados, buckets aprovados, quantidade mínima de cópias, horizonte em dias e idade máxima do inventário. O inventário declara buckets, chaves KMS e versões. O operador deve mapear réplicas para o mesmo objeto lógico e normalizar chaves que compartilhem o mesmo material/domínio de controle. O digest deve representar os bytes efetivos de recuperação em uma coleta confiável; ETag não é aceito como SHA-256. A ferramenta não recalcula hashes de objetos remotos. Campos e limites: [schema](docs/SCHEMA.md).

## 5. Algoritmo de independência

Para cada objeto esperado, versões elegíveis produzem arestas `(conta, região)`. O algoritmo encontra um matching de cardinalidade máxima por caminhos aumentantes iterativos. Assim, duplicatas no mesmo par não elevam a contagem e nenhuma conta ou região é usada duas vezes na seleção. Exemplo: A/X, A/Y, B/X permite A/Y + B/X (duas cópias), enquanto uma escolha gulosa de A/X poderia encontrar somente uma. As testemunhas identificam os pares selecionados, não uma comprovação de independência administrativa real.

O controle de chaves compartilhadas é conservador: exclui todos os candidatos que compartilham o mesmo ID KMS em mais de um par de domínio, mesmo quando uma seleção alternativa poderia alcançar um resultado maior. A política de buckets é um conjunto de buckets obrigatórios e permitidos. Retenção padrão e exposição a bypass geram achados separados; a elegibilidade de versões fixas não depende da configuração padrão atual.

## 6. Desenvolvimento e CI/CD

```bash
python -m pip install .
python -m unittest discover -s tests -v
python -m compileall -q src
```

A matriz de CI roda Python 3.11, 3.12 e 3.13 em Linux, Windows e macOS. Actions são fixadas por SHA, checkout sem persistência de credenciais e permissões mínimas. O job de release em `main` depende da matriz completa; gera ZIP reproduzível, SHA-256 e release v1.0.0 somente se a tag não existir. A automação não publica no PyPI. A execução remota é necessária para comprovar compatibilidade multiplataforma. Não altere workflows ou políticas sem revisão independente.

## 7. Limitações e uso responsável

- Não valida assinatura/autenticidade, integridade da coleta ou completude real do inventário; `complete` é uma declaração da origem.
- Não simula IAM, SCP, grants KMS, políticas de bucket, credenciais de restauração, lifecycle, replicação, S3 Express ou fornecedores compatíveis.
- Não testa leitura real, corrupção, consistência de aplicativos, RPO/RTO, disponibilidade futura de KMS ou independência entre organizações.
- Não implementa retenção variável, event hold ou DSSE-KMS. Normalize evidência desconhecida como desconhecida e investigue.
- A comparação usa o mesmo instante para ambos os snapshots. Baseline antiga pode reduzir artificialmente a capacidade anterior a zero; preserve histórico e não confunda ausência de regressão com aprovação.
- O modelo pode gerar falsos positivos e negativos se IDs, digests, mapeamento de réplicas ou evidência estiverem incorretos. Não use como única barreira de segurança.

Não publique snapshots reais, ARNs, nomes de clientes, chaves, credenciais ou logs sensíveis. Use somente dados sanitizados; consulte [SECURITY.md](SECURITY.md) e [modelo de ameaças](docs/THREAT_MODEL.md).

## 8. Referências

- [AWS S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
- [Considerações de Object Lock e KMS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)
- [S3 Inventory](https://docs.aws.amazon.com/AmazonS3/latest/userguide/configure-inventory.html)
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Licença MIT · [Felipe Silva](https://github.com/felipewatter) · [Como contribuir](CONTRIBUTING.md).
