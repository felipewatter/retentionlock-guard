# Runbook operacional

1. Defina objetos indispensáveis à recuperação, janela e número mínimo de cópias com o responsável por DR. Mantenha os digests confiáveis em um manifesto separado e protegido.
2. Por uma rotina autorizada externa, obtenha inventário de todas as versões, retenção/holds e estado das chaves, preferencialmente S3 Inventory e metadados complementares. Normalize IDs e evidência conforme schema; não exporte segredos. Não use ETag como SHA-256. Marque coleta parcial como `complete=false`.
3. Rode `retentionlock audit --policy policy.json --snapshot inventory.json`. Exit 1 ou 2 deve bloquear o gate por padrão. Se a data do executor não for confiável, corrija a origem do relógio; não retrodate para obter aprovação.
4. Compare snapshots com `compare --baseline previous.json --snapshot inventory.json --policy policy.json`. Analise novos e persistentes; confirme se achados de versão desaparecida são falha de coleta ou incidente. Retenção Compliance reduzida antes do vencimento é evidência contraditória e merece investigação urgente.
5. Para cada achado, encaminhe ao time responsável: retenção/backup, KMS/IAM, operação de storage ou coleta. A revisão de remediação é manual, com autorização e segregação de funções.
6. Verifique recuperação real em ambiente isolado e autorizado, acesso às chaves e consistência dos dados. Registre resultados, preserve evidências e reavalie política. Não trate o relatório como garantia de RTO/RPO.

Não publique relatórios reais em repositórios públicos. Use apenas exemplos sintéticos no CI público. Antes de mudar thresholds, obtenha aprovação da equipe de segurança. Um baseline antigo não deve ser tratado como fonte confiável de capacidade atual.
