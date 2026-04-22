<div align="center">

```
  ██████  ██░ ██  ▄▄▄      ▓█████▄  ▒█████   █     █░
▒██    ▒ ▓██░ ██▒▒████▄    ▒██▀ ██▌▒██▒  ██▒▓█░ █ ░█░
░ ▓██▄   ▒██▀▀██░▒██  ▀█▄  ░██   █▌▒██░  ██▒▒█░ █ ░█
  ▒   ██▒░▓█ ░██ ░██▄▄▄▄██ ░▓█▄   ▌▒██   ██░░█░ █ ░█
▒██████▒▒░▓█▒░██▓ ▓█   ▓██▒░▒████▓ ░ ████▓▒░░░██▒██▓
▒ ▒▓▒ ▒ ░ ▒ ░░▒░▒ ▒▒   ▓▒█░ ▒▒▓  ▒ ░ ▒░▒░▒░ ░ ▓░▒ ▒

  ███████  ██████  █████  ███    ██ ███    ██ ███████ ██████
  ██      ██      ██   ██ ████   ██ ████   ██ ██      ██   ██
  ███████ ██      ███████ ██ ██  ██ ██ ██  ██ █████   ██████
       ██ ██      ██   ██ ██  ██ ██ ██  ██ ██ ██      ██   ██
  ███████  ██████ ██   ██ ██   ████ ██   ████ ███████ ██   ██
```

### `// Network Scanner — Shadow Suite`

**Port Scanning · Banner Grabbing · OS Detection · HTTP Analysis**

[![Python](https://img.shields.io/badge/Python-3.6+-3776AB?style=for-the-badge&logo=python&logoColor=white)](.)
[![No Dependencies](https://img.shields.io/badge/dependencies-none-52c98b?style=for-the-badge)](.)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=for-the-badge)](.)
[![License](https://img.shields.io/badge/license-MIT-f0c94d?style=for-the-badge)](.)
[![Shadow Suite](https://img.shields.io/badge/Shadow-Suite-e05260?style=for-the-badge)](https://github.com/mrjoker-web)

</div>

---

## `> about`

**ShadowScanner V 1.0** é um network scanner de linha de comandos construído em Python puro — sem dependências externas. Comparado com o outro scanner que fiz, esta versão e melhorada.

Inspirado no Nmap, com a identidade visual da **Shadow Suite**, combina port scanning multi-thread com banner grabbing, detecção de OS e análise de segurança de headers HTTP — tudo num único ficheiro, com output colorido e export JSON para integração com o resto do pipeline.

```
ShadowSub   →  encontra subdomínios
     ↓
ShadowProbe →  verifica quais estão ativos
     ↓
ShadowScan  →  analisa portas e serviços
     ↓
ShadowScanner → scan profundo + headers + OS   ← és aqui
```

---

## `> features`

```
┌──────────────────────────────────────────────────────────────┐
│                        MÓDULOS                               │
├──────────────────────┬───────────────────────────────────────┤
│ 🔍 Port Scanner       │ Multi-thread · Top ports · Full scan  │
│ 🏷️  Banner Grabbing   │ Probes por protocolo (FTP,SSH,HTTP…)  │
│ 🖥️  OS Detection      │ Via TTL do ping + análise de banners  │
│ 🌐 HTTP Analysis      │ Headers de segurança + findings        │
│ 📄 JSON Export        │ Output estruturado para pipelines      │
│ 🎨 Output colorido    │ Estilo terminal · --no-color opcional  │
└──────────────────────┴───────────────────────────────────────┘
```

**Headers HTTP verificados:**

| Header | Protecção | Severidade |
|--------|-----------|-----------|
| `Strict-Transport-Security` | HSTS | 🔴 Critical |
| `Content-Security-Policy` | XSS / Injection | 🔴 Critical |
| `X-Frame-Options` | Clickjacking | 🟠 High |
| `X-Content-Type-Options` | MIME Sniffing | 🟡 Medium |
| `Referrer-Policy` | Info Leakage | 🟡 Medium |
| `Permissions-Policy` | Feature abuse | 🔵 Low |
| `Server` / `X-Powered-By` | Tech Disclosure | ⚪ Info |

---

## `> requirements`

```bash
Python 3.6+   # sem dependências externas
```

Funciona em **Linux**, **macOS** e **Windows**. Alguns módulos (OS detection via TTL) funcionam melhor em Linux com permissões root.

---

## `> install`

```bash
# Clona o repositório
git clone https://github.com/mrjoker-web/ShadowScanner.git
cd ShadowScanner

# Dá permissão de execução (Linux/macOS)
chmod +x shadowscanner.py

# Corre
python shadowscanner.py --help
```

---

## `> usage`

```bash
python shadowscanner.py <target> [opções]
```

### Exemplos

```bash
# Scan básico (portas comuns)
python shadowscanner.py scanme.nmap.org

# Portas específicas
python shadowscanner.py 192.168.1.1 -p 22,80,443,8080

# Portas em range
python shadowscanner.py 192.168.1.1 -p 1-1024

# Top ports com mais velocidade
python shadowscanner.py target.com --top-ports --threads 200

# Scan completo (todas as 65535 portas)
python shadowscanner.py target.com --full

# Exportar resultados para JSON
python shadowscanner.py target.com --top-ports -o results.json

# Só port scan (sem banner/OS/HTTP)
python shadowscanner.py target.com --no-banner --no-os --no-http

# Sem cores (para pipes ou logs)
python shadowscanner.py target.com --no-color
```

### Todas as opções

```
positional:
  target                  Hostname ou IP alvo

opcional:
  -p, --ports             Portas a scannar (ex: 22,80,443 ou 1-1024)
  --top-ports             Scan a lista extendida de top ports
  --full                  Scan de todas as 65535 portas
  -t, --timeout FLOAT     Timeout por socket em segundos (default: 1.0)
  --threads INT           Threads concorrentes (default: 100)
  -o, --output FILE       Exportar resultados para ficheiro JSON
  --no-banner             Ignorar banner grabbing
  --no-os                 Ignorar detecção de OS
  --no-http               Ignorar análise de headers HTTP
  --no-color              Output sem cores
  -h, --help              Mostrar ajuda
```

---

## `> output example`

```
  [*] Host:   scanme.nmap.org
  [*] IP:     45.33.32.156
  [*] Time:   2025-01-15 22:31:04

  ── PORT SCAN ────────────────────────────────────────────

  PORT     STATE      SERVICE
  ────────────────────────────────────────────────────────
  22/tcp   open       SSH
  80/tcp   open       HTTP
  443/tcp  open       HTTPS
  9929/tcp open       unknown

  [+] Done in 2.3s — 4 open / 25 scanned

  ── BANNER GRABBING ──────────────────────────────────────

  [*] Grabbing banner on port 22 ...
    ↳ SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
  [*] Grabbing banner on port 80 ...
    ↳ HTTP/1.1 200 OK Server: Apache/2.4.7

  ── OS DETECTION ─────────────────────────────────────────

  [*] TTL detected: 61
  [+] Likely OS: Linux (via TTL fingerprint)
  [+] Likely OS: Linux (via Banner analysis)

  ── HTTP HEADER ANALYSIS ─────────────────────────────────

  [+] HTTP 200 — Analysing 12 headers
  ✓  Server: Apache/2.4.7
  ✗  Strict-Transport-Security — MISSING (HSTS protection)
  ✗  Content-Security-Policy — MISSING (CSP protection)
  ✗  X-Frame-Options — MISSING (Clickjacking protection)

  ── SUMMARY ──────────────────────────────────────────────

  Target:     scanme.nmap.org (45.33.32.156)
  Open ports: 4
  OS guess:   Linux

  ⚠  Port 80 — Missing critical headers:
     • Strict-Transport-Security
     • Content-Security-Policy
     • X-Frame-Options
```

---

## `> json output`

```json
{
  "meta": {
    "tool": "ShadowScanner v1.0",
    "author": "Mr Joker — github.com/mrjoker-web",
    "target": "scanme.nmap.org",
    "ip": "45.33.32.156",
    "scan_time": "2025-01-15T22:31:04"
  },
  "open_ports": [
    { "port": 22, "service": "SSH", "state": "open" },
    { "port": 80, "service": "HTTP", "state": "open" }
  ],
  "banners": {
    "22": "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13",
    "80": "HTTP/1.1 200 OK Server: Apache/2.4.7"
  },
  "os_detection": [
    { "os": "Linux", "method": "TTL fingerprint" }
  ],
  "http_analysis": {
    "80": {
      "status": 200,
      "findings": [
        { "header": "Strict-Transport-Security", "status": "missing", "severity": "critical" }
      ]
    }
  }
}
```

---

## `> roadmap`

```
✅ Port scanning multi-thread
✅ Banner grabbing com probes por protocolo
✅ OS detection via TTL + banners
✅ HTTP security header analysis
✅ Export JSON estruturado
✅ Output colorido com --no-color
🔄 CVE lookup por versão de serviço detectada
🔄 Integração directa com ShadowSub / ShadowProbe
🔄 Report HTML automático
🔄 UDP scanning
🔄 SSL/TLS certificate analysis
🔄 Shadow CLI — pipeline unificado
```

---

## `> shadow suite`

O ShadowScanner faz parte do ecossistema **Shadow Suite**:

| Tool | Descrição | Repo |
|------|-----------|------|
| 🌐 ShadowSub | Subdomain finder | [mrjoker-web/ShadowSub](https://github.com/mrjoker-web/ShadowSub) |
| ⚡ ShadowProbe | HTTP/HTTPS probe | [mrjoker-web/ShadowProbe](https://github.com/mrjoker-web/ShadowProbe) |
| 🔍 ShadowScan | Recon tool | [mrjoker-web/ShadowScan-Tool](https://github.com/mrjoker-web/ShadowScan-Tool) |
| 🛡️ ShadowScanner | Network scanner | **este repo** |

---

## `> disclaimer`

```
⚠  AVISO LEGAL

Esta ferramenta foi desenvolvida exclusivamente para:
  • Fins educacionais
  • Testes em sistemas próprios
  • Ambientes com autorização expressa por escrito

O autor não se responsabiliza por qualquer uso indevido.
Utiliza sempre de forma ética e legal.
```

---

## `> author`

<div align="center">

Feito por **[Mr Joker](https://github.com/mrjoker-web)** — Aspiring Pentester & Python Tools Developer · Lisboa, PT

[![GitHub](https://img.shields.io/badge/GitHub-mrjoker--web-181717?style=for-the-badge&logo=github)](https://github.com/mrjoker-web)
[![Telegram](https://img.shields.io/badge/Telegram-mr__joker78-2CA5E0?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/mr_joker78)
[![Twitter/X](https://img.shields.io/badge/X-mrjoker3790-000000?style=for-the-badge&logo=x&logoColor=white)](https://x.com/mrjoker3790)

*Se achares útil, deixa uma ⭐ — ajuda o projeto a crescer!*

</div>
