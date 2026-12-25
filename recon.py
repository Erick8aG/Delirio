#!/usr/bin/env python3
"""
domain-recon
Herramienta de reconocimiento OSINT + escaneo de puertos para uso en pentesting autorizado.

USO: solo contra dominios/activos para los que tienes autorización explícita. RECUERDA QUE SOMOS LOS BUENOS JAJAJAJA
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

import dns.resolver
import requests

TIMEOUT = 30

# Puertos que yo conosco pero si tu sabes alguno ponlo sin poblema 
RIESGO_PUERTOS = {
    21: 9,    # FTP
    23: 10,   # Telnet
    25: 5,
    53: 4,
    110: 6,   # POP3 sin cifrar
    135: 7,   # RPC
    139: 8,   # NetBIOS
    143: 5,
    445: 9,   # SMB (EternalBlue, etc.)
    1433: 8,  # MSSQL
    1521: 7,  # Oracle
    3306: 7,  # MySQL expuesto
    3389: 9,  # RDP
    5432: 6,  # PostgreSQL
    5900: 8,  # VNC
    6379: 8,  # Redis sin auth
    8080: 4,
    8443: 4,
    27017: 8, # MongoDB
}


def registros_dns(dominio):
    resultado = {}
    for tipo in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            resultado[tipo] = [r.to_text() for r in dns.resolver.resolve(dominio, tipo)]
        except Exception as e:
            resultado[tipo] = f"sin datos ({type(e).__name__})"
    return resultado


def rdap(dominio):
    r = requests.get(f"https://rdap.org/domain/{dominio}", timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()
    return {
        "estado": d.get("status", []),
        "fechas": {e["eventAction"]: e["eventDate"] for e in d.get("events", [])},
        "nameservers": [n.get("ldhName") for n in d.get("nameservers", [])],
    }


def subdominios(dominio):
    r = requests.get("https://crt.sh/",
                     params={"q": f"%.{dominio}", "output": "json"},
                     timeout=60)
    r.raise_for_status()
    nombres = set()
    for cert in r.json():
        for n in cert["name_value"].splitlines():
            n = n.lower().removeprefix("*.")
            if n == dominio or n.endswith("." + dominio):
                nombres.add(n)
    return sorted(nombres)


def robots(dominio):
    r = requests.get(f"https://{dominio}/robots.txt", timeout=TIMEOUT)
    if r.status_code != 200:
        return f"HTTP {r.status_code}"
    return [l.strip() for l in r.text.splitlines()
            if l.lower().startswith(("disallow", "allow", "sitemap"))]


def wayback(dominio):
    r = requests.get("https://archive.org/wayback/available",
                     params={"url": dominio}, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json().get("archived_snapshots", {}).get("closest", "sin capturas")


def severidad(puerto, servicio):
    base = RIESGO_PUERTOS.get(puerto, 2)  # default: riesgo bajo si no está catalogado
    if servicio and "ssl" not in servicio.lower() and puerto in (21, 23, 110, 143, 3389, 5900):
        base += 1
    return min(base, 10)


def nmap_scan(dominio, top_ports=1000, timing="T3"):
    if shutil.which("nmap") is None:
        return "sin datos (nmap no está instalado; en Kali: sudo apt install nmap)"

    try:
        # Me GUSTA SABER QUE HACEN LAS COSAS Y SI TE LO PONGO ES PARA QUE TU TAMBIEN APRENDAS 
        # -sS: escaneo SYN ("silencioso", no completa el handshake TCP)
        # -sV: detección de versión de servicio
        # -Tx: temporización
        # --top-ports: puertos más comunes, evita escaneo completo (más ruidoso/lento)
        # -Pn: no asume que el host está caído si no responde a ping
        cmd = [
            "nmap", "-sS", "-sV", f"-{timing}", "--top-ports", str(top_ports),
            "-Pn", "-oX", "-", dominio
        ]
        proceso = subprocess.run(
            cmd, capture_output=True, text=True, timeout=900
        )
    except subprocess.TimeoutExpired:
        return "sin datos (tiempo de espera agotado)"
    except PermissionError:
        return "sin datos (requiere privilegios de root para -sS; ejecuta con sudo)"
    except Exception as e:
        return f"sin datos ({type(e).__name__})"

    if proceso.returncode != 0:
        detalle = proceso.stderr.strip().splitlines()[-1] if proceso.stderr.strip() else ""
        if "requires root" in (proceso.stderr or "").lower() or "root privileges" in (proceso.stderr or "").lower():
            return "sin datos (requiere privilegios de root para -sS; ejecuta con sudo)"
        return f"sin datos (nmap devolvió código {proceso.returncode}: {detalle})"

    try:
        root = ET.fromstring(proceso.stdout)
    except ET.ParseError:
        return "sin datos (no se pudo parsear la salida de nmap)"

    hallazgos = []
    for host in root.findall("host"):
        for puerto_el in host.findall(".//port"):
            estado = puerto_el.find("state")
            if estado is None or estado.get("state") != "open":
                continue
            puerto = int(puerto_el.get("portid"))
            protocolo = puerto_el.get("protocol")
            servicio_el = puerto_el.find("service")
            servicio = servicio_el.get("name") if servicio_el is not None else None
            producto = servicio_el.get("product") if servicio_el is not None else None
            version = servicio_el.get("version") if servicio_el is not None else None

            hallazgos.append({
                "puerto": puerto,
                "protocolo": protocolo,
                "servicio": servicio or "desconocido",
                "producto": producto,
                "version": version,
                "severidad": severidad(puerto, servicio),
            })

    if not hallazgos:
        return "sin datos (no se encontraron puertos abiertos)"

    # ESTA PARTE TE AYUDARA A SABER EL ESTADO DE CRITICO DEL MAS ALTO AL MAS BAJO XD
    
    hallazgos.sort(key=lambda h: h["severidad"], reverse=True)
    return hallazgos


class C:
    """Códigos ANSI para colorear la salida, estilo terminal de Kali."""
    VERDE = "\033[92m"
    ROJO = "\033[91m"
    AMARILLO = "\033[93m"
    CIAN = "\033[96m"
    AZUL = "\033[94m"
    GRIS = "\033[90m"
    NEGRITA = "\033[1m"
    FIN = "\033[0m"

    @classmethod
    def desactivar(cls):
        for atributo in ("VERDE", "ROJO", "AMARILLO", "CIAN", "AZUL", "GRIS", "NEGRITA", "FIN"):
            setattr(cls, atributo, "")


def banner(titulo):
    linea = "=" * 60
    print(f"\n{C.AZUL}{linea}{C.FIN}")
    print(f"{C.NEGRITA}{C.CIAN}  {titulo}{C.FIN}")
    print(f"{C.AZUL}{linea}{C.FIN}")


def es_sin_datos(valor):
    return isinstance(valor, str) and (
        valor.startswith("sin datos") or valor.startswith("error") or valor.startswith("HTTP")
    )


def mostrar_dns(datos):
    banner("REGISTROS DNS")
    for tipo, valor in datos.items():
        if es_sin_datos(valor):
            print(f"  {C.GRIS}[{tipo}] {valor}{C.FIN}")
        else:
            print(f"  {C.VERDE}[{tipo}]{C.FIN}")
            for v in valor:
                print(f"      - {v}")


def mostrar_rdap(datos):
    banner("INFORMACIÓN RDAP / WHOIS")
    if es_sin_datos(datos):
        print(f"  {C.GRIS}{datos}{C.FIN}")
        return
    print(f"  {C.VERDE}Estado:{C.FIN} {', '.join(datos['estado']) or 'sin datos'}")
    print(f"  {C.VERDE}Nameservers:{C.FIN}")
    for ns in datos["nameservers"]:
        print(f"      - {ns}")
    print(f"  {C.VERDE}Fechas:{C.FIN}")
    for accion, fecha in datos["fechas"].items():
        print(f"      - {accion}: {fecha}")


def mostrar_subdominios(datos):
    banner("SUBDOMINIOS ENCONTRADOS (crt.sh)")
    if es_sin_datos(datos):
        print(f"  {C.GRIS}{datos}{C.FIN}")
        return
    if not datos:
        print(f"  {C.GRIS}sin datos (no se encontraron subdominios){C.FIN}")
        return
    for sub in datos:
        print(f"  {C.VERDE}+{C.FIN} {sub}")


def mostrar_robots(datos):
    banner("ROBOTS.TXT")
    if es_sin_datos(datos):
        print(f"  {C.GRIS}{datos}{C.FIN}")
        return
    if not datos:
        print(f"  {C.GRIS}sin datos (archivo vacío){C.FIN}")
        return
    for linea in datos:
        print(f"  {linea}")


def mostrar_wayback(datos):
    banner("WAYBACK MACHINE")
    if es_sin_datos(datos) or not datos:
        print(f"  {C.GRIS}sin datos (sin capturas){C.FIN}")
        return
    print(f"  {C.VERDE}Captura más cercana:{C.FIN}")
    for k, v in datos.items():
        print(f"      - {k}: {v}")


def mostrar_nmap(datos):
    banner("ESCANEO NMAP (de mayor a menor riesgo)")
    if es_sin_datos(datos):
        print(f"  {C.GRIS}{datos}{C.FIN}")
        return
    for h in datos:
        sev = h["severidad"]
        if sev >= 8:
            color = C.ROJO
        elif sev >= 5:
            color = C.AMARILLO
        else:
            color = C.VERDE
        producto = f" ({h['producto']} {h['version']})".rstrip() if h["producto"] else ""
        print(f"  {color}[Riesgo {sev:>2}/10]{C.FIN} "
              f"{h['puerto']}/{h['protocolo']} - {h['servicio']}{producto}")


def parsear_argumentos():
    parser = argparse.ArgumentParser(
        prog="domain-recon",
        description="Reconocimiento OSINT + escaneo nmap para pentesting autorizado.",
    )
    parser.add_argument("dominio", nargs="?", help="Dominio a analizar (si se omite, se pregunta por consola)")
    parser.add_argument("-o", "--output-dir", default=".", help="Carpeta donde guardar el JSON de respaldo (default: directorio actual)")
    parser.add_argument("--no-nmap", action="store_true", help="Omite el escaneo nmap (solo OSINT pasivo)")
    parser.add_argument("--top-ports", type=int, default=1000, help="Cantidad de puertos más comunes a escanear con nmap (default: 1000)")
    parser.add_argument("--no-color", action="store_true", help="Desactiva colores ANSI en la salida")
    return parser.parse_args()


def main():
    args = parsear_argumentos()

    if args.no_color or not sys.stdout.isatty():
        C.desactivar()

    dominio = args.dominio or input("¿Qué dominio quieres analizar? ").strip().lower()
    dominio = dominio.strip().lower()
    dominio = dominio.removeprefix("https://").removeprefix("http://").split("/")[0]
    if not dominio:
        sys.exit("No escribiste ningún dominio.")

    if not args.no_nmap and shutil.which("nmap") and os.geteuid() != 0:
        print(f"{C.AMARILLO}[!] No estás corriendo como root: el escaneo -sS de nmap puede fallar o degradarse."
              f" Considera usar: sudo domain-recon {dominio}{C.FIN}\n")

    informe = {"dominio": dominio}
    tareas = [
        ("dns", registros_dns, mostrar_dns),
        ("rdap", rdap, mostrar_rdap),
        ("subdominios", subdominios, mostrar_subdominios),
        ("robots", robots, mostrar_robots),
        ("wayback", wayback, mostrar_wayback),
    ]
    if not args.no_nmap:
        tareas.append(("nmap", lambda d: nmap_scan(d, top_ports=args.top_ports), mostrar_nmap))

    print(f"\n{C.NEGRITA}{C.CIAN}[*] Analizando objetivo: {dominio}{C.FIN}")

    try:
        for nombre, funcion, mostrar in tareas:
            print(f"{C.GRIS}[*] Consultando {nombre}...{C.FIN}")
            try:
                resultado = funcion(dominio)
                informe[nombre] = resultado
                mostrar(resultado)
            except Exception as e:
                informe[nombre] = f"error: {e}"
                mostrar(f"error: {e}")
    except KeyboardInterrupt:
        print(f"\n{C.ROJO}[!] Interrumpido por el usuario. Guardando lo obtenido hasta ahora...{C.FIN}")

    os.makedirs(args.output_dir, exist_ok=True)
    archivo = os.path.join(args.output_dir, f"informe_{dominio}.json")
    with open(archivo, "w", encoding="utf-8") as f:
        json.dump(informe, f, indent=2, ensure_ascii=False)

    print(f"\n{C.AZUL}{'=' * 60}{C.FIN}")
    print(f"{C.VERDE}[+] Reporte en pantalla completo. Respaldo guardado en {archivo}{C.FIN}")


if __name__ == "__main__":
    main()






  
  # ^\___/^
 # /  o o  \
# (    "    )____
#  \  ___  /     \
#   \/   \/       |
#    |         |  |
#    (_____)___/  |
#          |      |
#          |______|
#           ||  ||
#          (__)(__)
           # ~ Delirio ~
    # by Erick8aG 🐉
