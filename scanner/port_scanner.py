#!/usr/bin/env python3
"""
Port Scanner - Laboratório de Cibersegurança
=============================================
Scanner de reconhecimento de rede para uso EXCLUSIVO em ambientes
de laboratório próprios (ex: containers locais, VMs de teste).

Funcionalidades:
- Varredura de portas TCP em um range definido
- Identificação de portas abertas
- Banner grabbing (captura de banner do serviço, quando disponível)
- Log de resultados em arquivo JSON

Uso:
    python3 port_scanner.py --host 127.0.0.1 --ports 1-1000
    python3 port_scanner.py --host 127.0.0.1 --ports 22,80,21,8080

AVISO LEGAL:
Este script deve ser usado SOMENTE em sistemas e redes sob sua
propriedade ou com autorização explícita. Escanear redes de
terceiros sem permissão é ilegal em praticamente todas as
jurisdições.
"""

import argparse
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

DEFAULT_TIMEOUT = 1.0
DEFAULT_THREADS = 100


def parse_ports(port_arg: str) -> list[int]:
    """Converte string tipo '1-1000' ou '22,80,443' em lista de portas."""
    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        elif part:
            ports.add(int(part))
    return sorted(ports)


def grab_banner(sock: socket.socket) -> str | None:
    """Tenta capturar o banner enviado pelo serviço após a conexão."""
    try:
        sock.settimeout(0.8)
        banner = sock.recv(1024)
        return banner.decode(errors="ignore").strip()
    except (socket.timeout, OSError):
        return None


def scan_port(host: str, port: int, timeout: float) -> dict | None:
    """Testa uma única porta TCP; retorna detalhes se estiver aberta."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            if result == 0:
                banner = grab_banner(sock)
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "desconhecido"
                return {
                    "port": port,
                    "status": "aberta",
                    "service_guess": service,
                    "banner": banner,
                }
    except OSError:
        pass
    return None


def run_scan(host: str, ports: list[int], timeout: float, threads: int) -> list[dict]:
    open_ports = []
    print(f"[*] Iniciando varredura em {host} ({len(ports)} portas)...\n")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(scan_port, host, port, timeout): port for port in ports
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
                banner_info = f" | banner: {result['banner']}" if result["banner"] else ""
                print(
                    f"[+] Porta {result['port']}/tcp ABERTA "
                    f"(serviço provável: {result['service_guess']}){banner_info}"
                )

    open_ports.sort(key=lambda p: p["port"])
    return open_ports


def save_results(host: str, results: list[dict], output_path: str) -> None:
    report = {
        "host": host,
        "scan_time_utc": datetime.now(timezone.utc).isoformat(),
        "open_ports": results,
        "total_open": len(results),
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"\n[*] Resultados salvos em: {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Scanner de portas para laboratório de cibersegurança (uso ético/educacional)."
    )
    parser.add_argument("--host", required=True, help="Host/IP alvo (deve ser do seu lab)")
    parser.add_argument(
        "--ports", default="1-1024", help="Portas: '1-1000' ou '22,80,443' (padrão: 1-1024)"
    )
    parser.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT, help="Timeout por porta em segundos"
    )
    parser.add_argument(
        "--threads", type=int, default=DEFAULT_THREADS, help="Número de threads simultâneas"
    )
    parser.add_argument(
        "--output", default="scan_result.json", help="Arquivo de saída JSON"
    )
    args = parser.parse_args()

    print(
        "AVISO: use este scanner apenas em hosts que você possui ou tem\n"
        "autorização explícita para testar (ex: seu próprio laboratório).\n"
    )

    try:
        ports = parse_ports(args.ports)
    except ValueError:
        print("[!] Formato de portas inválido.", file=sys.stderr)
        sys.exit(1)

    results = run_scan(args.host, ports, args.timeout, args.threads)

    print(f"\n[*] Varredura concluída. {len(results)} porta(s) aberta(s) de {len(ports)} testadas.")
    save_results(args.host, results, args.output)


if __name__ == "__main__":
    main()
