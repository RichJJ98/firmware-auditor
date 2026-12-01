# Firmware Auditor

Ferramenta modular em Python para auditoria estática de segurança em sistemas de arquivos de firmware extraídos, combinando análise de hardening de binários e verificação de higiene do sistema de arquivos.

## Problema e Escopo Técnico

Imagens de firmware de dispositivos embarcados e equipamentos de rede frequentemente acumulam falhas críticas antes mesmo da implantação em produção:

1. **Binários sem proteções de compilação:** Executáveis compilados sem mitigações modernas de exploração de memória (como NX, PIE, RELRO, Stack Canaries ou símbolos de depuração expostos).
2. **Falhas de higiene no sistema de arquivos:** Permissões excessivas (SUID/SGID indevidos, diretórios com escrita global), chaves privadas, certificados, hashes de senha ou arquivos de configuração sensíveis embutidos na imagem.
3. **Auditoria manual inconsistente:** Revisões manuais de rootfs extraídos são lentas, sujeitas a omissões e difíceis de reproduzir em pipelines automatizados.

O **Firmware Auditor** automatiza essa inspeção por meio de uma arquitetura extensível de analisadores desacoplados, pipeline centralizado e geração estruturada de relatórios.

## Arquitetura do Projeto

```text
firmware-auditor/
├── __init__.py
├── __main__.py                 # Ponto de entrada via execução de pacote (`python -m`)
├── cli.py                      # Interface de linha de comando e parsing de argumentos
├── pyproject.toml              # Metadados do pacote Python e configuração de build/testes
├── core/
│   ├── pipeline.py             # Orquestração da execução dos analisadores sobre o alvo
│   └── reporter.py             # Consolidação e formatação dos achados da auditoria
├── analyzers/
│   ├── base.py                 # Contrato base e abstrações comuns para analisadores
│   ├── binary_hardening.py     # Auditoria de mitigações e atributos de segurança em binários
│   └── filesystem_hygiene.py   # Inspeção de permissões, artefatos sensíveis e higiene do rootfs
├── tests/
│   ├── conftest.py
│   ├── test_base_filesystem.py
│   ├── test_binary_hardening.py
│   ├── test_cli.py
│   ├── test_filesystem_hygiene.py
│   └── test_reporter.py
└── .github/workflows/
    └── ci.yml                  # Integração contínua e execução automatizada da suíte de testes
