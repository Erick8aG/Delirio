#!/usr/bin/env bash
# Instalador de domain-recon para Kali Linux (y otras distros basadas en Debian).
# Crea un entorno virtual aislado en /opt para no chocar con los paquetes
# "externally managed" de Python en Kali, y expone el comando `domain-recon`.

set -e

INSTALL_DIR="/opt/domain-recon"
BIN_NAME="domain-recon"
# Se instala en /usr/bin (no /usr/local/bin): sudo en Kali/Debian usa un
# secure_path fijo que SÍ incluye /usr/bin pero normalmente NO incluye
# /usr/local/bin, así que "sudo domain-recon" funciona sin tocar /etc/sudoers.
BIN_DIR="/usr/bin"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[*] Verificando dependencias del sistema..."

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 no encontrado. Instalando..."
    sudo apt update && sudo apt install -y python3 python3-venv python3-pip
fi

if ! command -v nmap >/dev/null 2>&1; then
    echo "[!] nmap no encontrado. Instalando..."
    sudo apt update && sudo apt install -y nmap
fi

if ! python3 -m venv --help >/dev/null 2>&1; then
    sudo apt update && sudo apt install -y python3-venv
fi

echo "[*] Creando directorio de instalación en ${INSTALL_DIR}..."
sudo mkdir -p "${INSTALL_DIR}"
sudo cp "${SCRIPT_DIR}/recon.py" "${INSTALL_DIR}/recon.py"
sudo cp "${SCRIPT_DIR}/requirements.txt" "${INSTALL_DIR}/requirements.txt"

echo "[*] Creando entorno virtual..."
sudo python3 -m venv "${INSTALL_DIR}/venv"

echo "[*] Instalando dependencias Python..."
sudo "${INSTALL_DIR}/venv/bin/pip" install --upgrade pip --quiet
sudo "${INSTALL_DIR}/venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt" --quiet

echo "[*] Creando comando ${BIN_NAME} en ${BIN_DIR}..."
# Si quedó una copia vieja en /usr/local/bin de una instalación anterior, se borra
# para que no quede un comando duplicado o desactualizado.
sudo rm -f "/usr/local/bin/${BIN_NAME}"
sudo tee "${BIN_DIR}/${BIN_NAME}" > /dev/null <<EOF
#!/usr/bin/env bash
exec "${INSTALL_DIR}/venv/bin/python3" "${INSTALL_DIR}/recon.py" "\$@"
EOF
sudo chmod +x "${BIN_DIR}/${BIN_NAME}"

echo ""
echo "[+] Instalación completa."
echo "[+] Uso:"
echo "      domain-recon ejemplo.com"
echo "      sudo domain-recon ejemplo.com        # recomendado, para que -sS de nmap funcione bien"
echo "      domain-recon --no-nmap ejemplo.com   # solo OSINT, sin escaneo de puertos"
echo "      domain-recon -o /ruta/salida ejemplo.com"
