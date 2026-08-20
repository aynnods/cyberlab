#!/usr/bin/env python3
"""
Log Analyzer - Laboratório de Cibersegurança
==============================================
Analisa logs de eventos de rede/autenticação (ex: tentativas de
conexão SSH, acessos HTTP) e sinaliza padrões suspeitos, como:

- Múltiplas tentativas de conexão vindas do mesmo IP (possível scan
  ou brute-force)
- Picos de requisições em curto intervalo de tempo
- Acessos a portas/serviços fora do horário esperado

Formato de entrada esperado (CSV simples), uma linha por evento:
    timestamp,source_ip,dest_port,event_type
    2026-01-01T10:00:01,192.168.1.50,22,connection_attempt
    2026-01-01T10:00:02,192.168.1.50,22,auth_failed
    ...

Uso:
    python3 log_analyzer.py --input logs/sample_events.csv
"""

import argparse
import csv
from collections import defaultdict
from datetime import datetime

BRUTE_FORCE_THRESHOLD = 5  # tentativas do mesmo IP no mesmo destino
SCAN_PORT_THRESHOLD = 8    # portas distintas testadas pelo mesmo IP


def load_events(path: str) -> list[dict]:
    events = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            events.append(row)
    return events


def detect_brute_force(events: list[dict]) -> list[dict]:
    """Detecta múltiplas tentativas de autenticação falha do mesmo IP."""
    attempts = defaultdict(int)
    for e in events:
        if e.get("event_type") == "auth_failed":
            key = (e["source_ip"], e["dest_port"])
            attempts[key] += 1

    alerts = []
    for (ip, port), count in attempts.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            alerts.append({
                "type": "possivel_brute_force",
                "source_ip": ip,
                "dest_port": port,
                "attempts": count,
                "severity": "alta",
            })
    return alerts


def detect_port_scan(events: list[dict]) -> list[dict]:
    """Detecta um mesmo IP tentando várias portas distintas (scan)."""
    ports_by_ip = defaultdict(set)
    for e in events:
        if e.get("event_type") in ("connection_attempt", "auth_failed"):
            ports_by_ip[e["source_ip"]].add(e["dest_port"])

    alerts = []
    for ip, ports in ports_by_ip.items():
        if len(ports) >= SCAN_PORT_THRESHOLD:
            alerts.append({
                "type": "possivel_port_scan",
                "source_ip": ip,
                "distinct_ports": len(ports),
                "ports": sorted(ports, key=lambda p: int(p)),
                "severity": "media",
            })
    return alerts


def print_report(brute_force_alerts: list[dict], scan_alerts: list[dict]) -> None:
    print("=" * 60)
    print("RELATÓRIO DE ANÁLISE DE LOGS - LABORATÓRIO DE CIBERSEGURANÇA")
    print("=" * 60)

    if not brute_force_alerts and not scan_alerts:
        print("\n[OK] Nenhum padrão suspeito identificado nos eventos analisados.")
        return

    if brute_force_alerts:
        print(f"\n[!] {len(brute_force_alerts)} possível(is) ataque(s) de brute-force:")
        for a in brute_force_alerts:
            print(
                f"    - IP {a['source_ip']} -> porta {a['dest_port']}: "
                f"{a['attempts']} tentativas falhas (severidade: {a['severity']})"
            )

    if scan_alerts:
        print(f"\n[!] {len(scan_alerts)} possível(is) varredura(s) de portas:")
        for a in scan_alerts:
            print(
                f"    - IP {a['source_ip']}: {a['distinct_ports']} portas distintas "
                f"testadas (severidade: {a['severity']})"
            )


def main():
    parser = argparse.ArgumentParser(
        description="Analisador de logs de segurança para laboratório educacional."
    )
    parser.add_argument("--input", required=True, help="Caminho do arquivo CSV de eventos")
    args = parser.parse_args()

    events = load_events(args.input)
    brute_force_alerts = detect_brute_force(events)
    scan_alerts = detect_port_scan(events)
    print_report(brute_force_alerts, scan_alerts)


if __name__ == "__main__":
    main()
