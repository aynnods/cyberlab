# 🔐 Laboratório de Cibersegurança

Projeto pessoal (2026) para estudo prático de segurança da informação,
reconhecimento de redes e análise de eventos de segurança.

> ⚠️ **Uso ético e educacional apenas.** Todas as ferramentas aqui devem
> ser usadas exclusivamente em ambientes próprios (containers/VMs locais),
> nunca contra sistemas de terceiros sem autorização explícita.

## 📌 Visão geral

Este repositório reúne três componentes que, juntos, simulam um mini
laboratório de segurança:

| Componente | Descrição |
|---|---|
| `docker-compose.yml` | Sobe um ambiente virtual isolado com serviços de teste (SSH, HTTP, FTP) |
| `scanner/port_scanner.py` | Script de reconhecimento: varredura de portas TCP e banner grabbing |
| `log_analyzer/log_analyzer.py` | Analisa logs de eventos e sinaliza padrões suspeitos (brute-force, port scan) |

## 🗂️ Estrutura do projeto

```
cyberlab/
├── docker-compose.yml       # Ambiente virtual com serviços de teste
├── web-content/
│   └── index.html            # Página servida pelo container web
├── scanner/
│   └── port_scanner.py       # Scanner de portas e serviços
├── log_analyzer/
│   └── log_analyzer.py       # Analisador de logs/eventos
├── logs/
│   └── sample_events.csv     # Exemplo de log de eventos para teste
└── README.md
```

## 🚀 Como usar

### 1. Subir o ambiente virtual do laboratório

Requer [Docker](https://docs.docker.com/get-docker/) e Docker Compose instalados.

```bash
docker compose up -d
```

Isso inicia três serviços locais:
- **SSH** em `localhost:2222` (usuário: `labuser`, senha: `labpassword`)
- **HTTP** em `localhost:8080`
- **FTP** em `localhost:21`

Para derrubar o ambiente:
```bash
docker compose down
```

### 2. Rodar o scanner de reconhecimento

```bash
python3 scanner/port_scanner.py --host 127.0.0.1 --ports 1-9000
```

Parâmetros disponíveis:
- `--host` — IP/host alvo (deve ser do seu laboratório)
- `--ports` — range (`1-1000`) ou lista (`22,80,443`)
- `--timeout` — timeout por porta em segundos (padrão: 1.0)
- `--threads` — threads simultâneas (padrão: 100)
- `--output` — arquivo JSON de saída (padrão: `scan_result.json`)

O resultado é impresso no terminal e salvo em JSON com todas as portas
abertas, serviço provável e banner capturado (quando disponível).

### 3. Analisar logs de eventos de segurança

```bash
python3 log_analyzer/log_analyzer.py --input logs/sample_events.csv
```

O script identifica:
- **Brute-force**: 5+ tentativas de autenticação falha do mesmo IP na mesma porta
- **Port scan**: mesmo IP tentando 8+ portas distintas

Um arquivo de exemplo (`logs/sample_events.csv`) já está incluído para
testar sem precisar gerar logs reais.

## 🧠 Objetivo de aprendizado

Este projeto foi criado para praticar, de forma controlada:
- Criação e gerenciamento de ambientes virtuais isolados (Docker)
- Fundamentos de reconhecimento de rede (varredura de portas, banner grabbing)
- Análise de tráfego/eventos e identificação de padrões de ataque comuns

## 🛠️ Tecnologias utilizadas

- Python 3.10+
- Docker / Docker Compose
- Sockets, threading (biblioteca padrão do Python)

## 📄 Licença

Uso livre para fins educacionais. Sinta-se à vontade para adaptar este
laboratório aos seus próprios estudos.
