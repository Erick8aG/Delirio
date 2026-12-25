# domain-recon

Herramienta de reconocimiento para pentesting: combina OSINT pasivo (DNS, RDAP/WHOIS,
subdominios vía crt.sh, robots.txt, Wayback Machine) con un escaneo activo de puertos
mediante `nmap`, mostrando todo en pantalla con colores y ordenado de mayor a menor riesgo.

> ⚠️ **Uso autorizado únicamente.** Esta herramienta hace un escaneo de puertos (`nmap -sS`),
> que es una técnica activa. Úsala solo contra dominios/activos para los que tengas
> autorización explícita por escrito. El escaneo de puertos sin permiso puede ser ilegal
> en la mayoría de los países.

## Instalación en Kali Linux

```bash
git clone https://github.com/<tu-usuario>/domain-recon.git
cd domain-recon
chmod +x install.sh
./install.sh
```

El instalador:
- Verifica/instala `python3`, `python3-venv` y `nmap` si faltan.
- Crea un entorno virtual aislado en `/opt/domain-recon` (para no pelear con el Python
  "externally managed" de Kali).
- Instala las dependencias Python (`dnspython`, `requests`).
- Crea el comando `domain-recon` en `/usr/local/bin`.

## Uso

```bash
# Modo interactivo (te pregunta el dominio)
domain-recon

# Pasando el dominio directo
domain-recon ejemplo.com

# Recomendado: con sudo, para que el SYN scan (-sS) de nmap funcione correctamente
sudo domain-recon ejemplo.com

# Solo OSINT pasivo, sin tocar nmap
domain-recon --no-nmap ejemplo.com

# Guardar el JSON de respaldo en otra carpeta
domain-recon -o ~/pentest/reportes ejemplo.com

# Escanear más puertos (por defecto son los 1000 más comunes)
sudo domain-recon --top-ports 5000 ejemplo.com
```

## Qué hace

| Módulo       | Fuente                                   | Qué obtiene |
|--------------|-------------------------------------------|-------------|
| DNS          | Resolución directa                        | Registros A, AAAA, MX, NS, TXT |
| RDAP/WHOIS   | rdap.org                                  | Estado del dominio, nameservers, fechas clave |
| Subdominios  | crt.sh (certificados públicos)            | Subdominios detectados vía Certificate Transparency |
| robots.txt   | HTTP directo al dominio                   | Rutas Disallow/Allow/Sitemap |
| Wayback      | archive.org                                | Captura archivada más cercana |
| nmap         | Escaneo SYN local (`-sS -sV`)              | Puertos abiertos, servicio, versión, ordenados por riesgo |

Cada módulo que no obtiene información lo indica explícitamente en pantalla
(`sin datos (...)`) en lugar de fallar en silencio.

Al final, además de lo que se ve en pantalla, se guarda un respaldo en
`informe_<dominio>.json` con todos los resultados en crudo.

## Desinstalar

```bash
sudo rm -rf /opt/domain-recon /usr/local/bin/domain-recon
```

## Requisitos

- Linux (probado en Kali). También funciona en otras distros Debian/Ubuntu.
- `nmap` instalado (el instalador lo instala si falta).
- Privilegios de root para el escaneo SYN (`-sS`) de nmap; sin root, nmap cae a un
  escaneo TCP connect más lento y ruidoso, o puede fallar según la versión.
