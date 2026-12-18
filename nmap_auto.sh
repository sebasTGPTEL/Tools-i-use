#!/usr/bin/env bash

set -euo pipefail

# --- Configuración por defecto ---
PROJECT_DIR="."
STEALTH=false
DO_DISCOVER=false
DO_TCP=false
DO_UDP=false
DO_REPORT=false

# Colores para salida legible
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

usage() {
    cat <<EOF
Uso: sudo $(basename "$0") [OPCIONES]

Opciones de ejecución (si no pasas ninguna, se abre el menú interactivo):
  -d, --discover       Descubrimiento de hosts vivos -> 00_scope/live_hosts.txt
  -t, --tcp            Escaneo TCP en dos fases (puertos abiertos -> -sC -sV)
  -u, --udp            Escaneo UDP táctico (top puertos críticos)
  -r, --report         Genera tabla resumen en Markdown -> 07_notes/nmap_report.md
  -a, --all            Ejecuta todo el flujo: discover -> tcp -> udp -> report

Modificadores:
  -s, --stealth        Control de ruido (-T2, sin --min-rate, menos reintentos)
  -p, --project DIR    Ruta de la carpeta raíz del proyecto (por defecto: directorio actual)
  -h, --help           Muestra esta ayuda

Ejemplos:
  sudo $(basename "$0")                         # Abre el menú interactivo
  sudo $(basename "$0") -a                      # Flujo completo en modo normal
  sudo $(basename "$0") -t -u --stealth         # TCP + UDP en modo sigiloso
  $(basename "$0") -r                           # Solo genera el reporte (no requiere root)
EOF
}

# --- Validaciones y utilidades ---

check_dependencies() {
    if ! command -v nmap >/dev/null 2>&1; then
        echo -e "${RED}[!] Error: nmap no está instalado.${NC}"
        exit 1
    fi
}

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[!] Esta operación requiere privilegios de root (necesario para -sS, -sU y sondas de descubrimiento).${NC}"
        echo -e "${YELLOW}[*] Ejecuta el script con: sudo $0 $*${NC}"
        exit 1
    fi
}

init_paths() {
    PROJECT_DIR=$(realpath "$PROJECT_DIR")
    SCOPE_DIR="$PROJECT_DIR/00_scope"
    NMAP_DIR="$PROJECT_DIR/02_enum/nmap"
    NOTES_DIR="$PROJECT_DIR/07_notes"

    IN_SCOPE="$SCOPE_DIR/in_scope.txt"
    EXCLUDE_FILE="$SCOPE_DIR/exclude.txt"
    LIVE_HOSTS="$SCOPE_DIR/live_hosts.txt"
    REPORT_FILE="$NOTES_DIR/nmap_report.md"

    if [[ ! -d "$SCOPE_DIR" || ! -d "$NMAP_DIR" ]]; then
        echo -e "${RED}[!] No se detectó la estructura del proyecto en: $PROJECT_DIR${NC}"
        echo -e "${YELLOW}[*] Ejecuta el script dentro de la carpeta del proyecto o indica la ruta con -p /ruta/proyecto.${NC}"
        exit 1
    fi

    mkdir -p "$NMAP_DIR" "$NOTES_DIR"
}

# Devuelve los permisos al usuario normal si se corrió con sudo
fix_perms() {
    if [[ -n "${SUDO_USER:-}" && -d "${PROJECT_DIR:-}" ]]; then
        chown -R "$SUDO_USER:$SUDO_USER" "$SCOPE_DIR" "$NMAP_DIR" "$NOTES_DIR" 2>/dev/null || true
    fi
}
trap fix_perms EXIT

# Valida que exista al menos un objetivo y prepara el arreglo de exclusiones
validate_scope() {
    if [[ ! -f "$IN_SCOPE" ]] || ! grep -qvE '^\s*(#|$)' "$IN_SCOPE"; then
        echo -e "${RED}[!] Alcance vacío: agrega al menos una IP, rango o dominio en $IN_SCOPE${NC}"
        return 1
    fi

    EXCLUDE_ARGS=()
    if [[ -f "$EXCLUDE_FILE" ]] && grep -qvE '^\s*(#|$)' "$EXCLUDE_FILE"; then
        EXCLUDE_ARGS=(--excludefile "$EXCLUDE_FILE")
        local excl_count
        excl_count=$(grep -cvE '^\s*(#|$)' "$EXCLUDE_FILE" || true)
        echo -e "${YELLOW}[*] Exclusiones activas: $excl_count entrada(s) respetadas desde 00_scope/exclude.txt${NC}"
    else
        echo -e "${BLUE}[*] Sin exclusiones definidas en 00_scope/exclude.txt${NC}"
    fi
}

# Selecciona live_hosts.txt si existe; si no, usa in_scope.txt
get_target_file() {
    if [[ -f "$LIVE_HOSTS" ]] && grep -qvE '^\s*(#|$)' "$LIVE_HOSTS"; then
        echo "$LIVE_HOSTS"
    else
        echo "$IN_SCOPE"
    fi
}

# --- Módulos de escaneo ---

run_discover() {
    require_root
    validate_scope || return 1

    local flags=()
    if [[ "$STEALTH" == true ]]; then
        echo -e "${YELLOW}[+] Descubrimiento de hosts (MODO STEALTH -T2)...${NC}"
        flags=(-sn -PE -PS80,443 -T2 --max-retries 1 -n)
    else
        echo -e "${GREEN}[+] Descubrimiento de hosts (MODO NORMAL -T4)...${NC}"
        flags=(-sn -PE -PS22,80,443,445,3389 -PA80,443 -T4 -n)
    fi

    nmap "${flags[@]}" -iL "$IN_SCOPE" ${EXCLUDE_ARGS[@]+"${EXCLUDE_ARGS[@]}"} \
        -oA "$NMAP_DIR/01_discovery"

    awk '/Status: Up/{print $2}' "$NMAP_DIR/01_discovery.gnmap" | sort -Vu > "$LIVE_HOSTS"

    local count
    count=$(wc -l < "$LIVE_HOSTS" | tr -d ' ')
    echo -e "${GREEN}[+] Descubrimiento finalizado: $count host(s) vivo(s) guardados en 00_scope/live_hosts.txt${NC}"
}

run_tcp_2phase() {
    require_root
    validate_scope || return 1

    local targets
    targets=$(get_target_file)
    echo -e "${BLUE}[*] Objetivos TCP tomados de: ${targets#"$PROJECT_DIR/"}${NC}"

    local p1_flags=()
    local p2_flags=()
    if [[ "$STEALTH" == true ]]; then
        echo -e "${YELLOW}[+] Fase 1 TCP (MODO STEALTH -T2): escaneando 65,535 puertos. Esto será lento para evitar alertas IDS/IPS...${NC}"
        p1_flags=(-sS -p- --open -T2 --max-retries 1 -n -Pn)
        p2_flags=(-sS -sC -sV -T2 --max-retries 1 -n -Pn)
    else
        echo -e "${GREEN}[+] Fase 1 TCP (MODO NORMAL -T4): barrido rápido de los 65,535 puertos...${NC}"
        p1_flags=(-sS -p- --open -T4 --min-rate 1000 -n -Pn)
        p2_flags=(-sS -sC -sV -T4 -n -Pn)
    fi

    local p1_base="$NMAP_DIR/tcp_phase1_all"
    nmap "${p1_flags[@]}" -iL "$targets" ${EXCLUDE_ARGS[@]+"${EXCLUDE_ARGS[@]}"} \
        -oA "$p1_base"

    echo -e "${GREEN}[+] Fase 2 TCP: enumerando versiones y scripts (-sC -sV) solo en puertos abiertos...${NC}"

    local found_any=false
    while IFS= read -r line; do
        local ip ports
        ip=$(echo "$line" | awk '{print $2}')
        ports=$(echo "$line" | grep -oE '[0-9]+/open/tcp' | cut -d'/' -f1 | paste -sd ',' - || true)

        if [[ -n "$ip" && -n "$ports" ]]; then
            found_any=true
            echo -e "${BLUE}    -> Escaneando $ip (puertos: $ports)${NC}"
            nmap "${p2_flags[@]}" -p "$ports" "$ip" ${EXCLUDE_ARGS[@]+"${EXCLUDE_ARGS[@]}"} \
                -oA "$NMAP_DIR/tcp_${ip}_detail" </dev/null
        fi
    done < <(grep "Ports:" "${p1_base}.gnmap" || true)

    if [[ "$found_any" == false ]]; then
        echo -e "${YELLOW}[!] No se encontraron puertos TCP abiertos en los objetivos.${NC}"
    else
        echo -e "${GREEN}[+] Escaneo TCP en dos fases completado. Salidas en 02_enum/nmap/${NC}"
    fi
}

run_udp_tactical() {
    require_root
    validate_scope || return 1

    local targets
    targets=$(get_target_file)
    echo -e "${BLUE}[*] Objetivos UDP tomados de: ${targets#"$PROJECT_DIR/"}${NC}"

    local flags=()
    if [[ "$STEALTH" == true ]]; then
        echo -e "${YELLOW}[+] Escaneo UDP táctico (MODO STEALTH -T2, Top 20)...${NC}"
        flags=(-sU --top-ports 20 --open -T2 --max-retries 1 --version-intensity 0 -n -Pn)
    else
        echo -e "${GREEN}[+] Escaneo UDP táctico (MODO NORMAL -T4, Top 50)...${NC}"
        flags=(-sU --top-ports 50 --open -T4 --min-rate 500 --version-intensity 0 -n -Pn)
    fi

    nmap "${flags[@]}" -iL "$targets" ${EXCLUDE_ARGS[@]+"${EXCLUDE_ARGS[@]}"} \
        -oA "$NMAP_DIR/udp_top"

    echo -e "${GREEN}[+] Escaneo UDP completado. Salidas en 02_enum/nmap/udp_top.*${NC}"
}

run_report() {
    echo -e "${GREEN}[+] Generando reporte Markdown desde 02_enum/nmap/...${NC}"

    local files=()
    # Prioriza los archivos detallados de Fase 2; si no existen, usa Fase 1
    shopt -s nullglob
    local detail_files=("$NMAP_DIR"/tcp_*_detail.gnmap)
    if [[ ${#detail_files[@]} -gt 0 ]]; then
        files+=("${detail_files[@]}")
    elif [[ -f "$NMAP_DIR/tcp_phase1_all.gnmap" ]]; then
        files+=("$NMAP_DIR/tcp_phase1_all.gnmap")
    fi

    if [[ -f "$NMAP_DIR/udp_top.gnmap" ]]; then
        files+=("$NMAP_DIR/udp_top.gnmap")
    fi
    shopt -u nullglob

    if [[ ${#files[@]} -eq 0 ]]; then
        echo -e "${YELLOW}[!] No hay archivos .gnmap de puertos en $NMAP_DIR para generar el reporte.${NC}"
        return 1
    fi

    {
        echo "# Resumen de Escaneo Nmap"
        echo ""
        echo "- **Proyecto:** $(basename "$PROJECT_DIR")"
        echo "- **Generado:** $(date '+%Y-%m-%d %H:%M:%S')"
        echo "- **Modo de último escaneo:** $( [[ "$STEALTH" == true ]] && echo "Stealth (-T2)" || echo "Normal (-T4)" )"
        echo ""
        echo "## Puertos y Servicios Detectados"
        echo ""
        echo "| IP | Puerto | Estado | Servicio | Versión |"
        echo "|---|---|---|---|---|"

        awk '
        /Ports:/ {
            ip = $2
            sub(/.*Ports: /, "")
            sub(/\t.*/, "")
            n = split($0, arr, ", ")
            for (i = 1; i <= n; i++) {
                m = split(arr[i], f, "/")
                state = f[2]
                if (state == "open" || state == "open|filtered") {
                    port = f[1]
                    proto = f[3]
                    svc = (f[5] != "" ? f[5] : "desconocido")
                    ver = f[7]
                    for (j = 8; j <= m; j++) {
                        if (f[j] != "") ver = ver "/" f[j]
                    }
                    if (ver == "") ver = "-"
                    gsub(/\|/, "\\|", ver)
                    printf "| %s | %s/%s | %s | %s | %s |\n", ip, port, proto, state, svc, ver
                }
            }
        }' "${files[@]}" | sort -Vu
    } > "$REPORT_FILE"

    echo -e "${GREEN}[+] Reporte guardado en: 07_notes/nmap_report.md${NC}"
}

# --- Menú interactivo ---

show_menu() {
    while true; do
        local scope_n=0 live_n=0 excl_n=0
        [[ -f "$IN_SCOPE" ]] && scope_n=$(grep -cvE '^\s*(#|$)' "$IN_SCOPE" || true)
        [[ -f "$LIVE_HOSTS" ]] && live_n=$(grep -cvE '^\s*(#|$)' "$LIVE_HOSTS" || true)
        [[ -f "$EXCLUDE_FILE" ]] && excl_n=$(grep -cvE '^\s*(#|$)' "$EXCLUDE_FILE" || true)

        local stealth_label="${GREEN}OFF (Normal -T4)${NC}"
        [[ "$STEALTH" == true ]] && stealth_label="${YELLOW}ON  (Sigiloso -T2)${NC}"

        echo ""
        echo -e "${BLUE}================================================${NC}"
        echo -e "  NMAP AUTO - Proyecto: ${GREEN}$(basename "$PROJECT_DIR")${NC}"
        echo -e "  Alcance: $scope_n | Vivos: $live_n | Excluidos: $excl_n"
        echo -e "  Control de ruido (Stealth): $stealth_label"
        echo -e "${BLUE}================================================${NC}"
        echo "  1) Descubrimiento de hosts (live_hosts.txt)"
        echo "  2) Escaneo TCP en dos fases (-p- -> -sC -sV)"
        echo "  3) Escaneo UDP táctico (Top puertos)"
        echo "  4) Generar reporte Markdown (07_notes/nmap_report.md)"
        echo "  5) Ejecutar todo el flujo (1 -> 2 -> 3 -> 4)"
        echo "  6) Alternar modo Stealth (ON/OFF)"
        echo "  0) Salir"
        echo ""
        read -rp "Selecciona una opción: " opt

        case "$opt" in
            1) run_discover || true ;;
            2) run_tcp_2phase || true ;;
            3) run_udp_tactical || true ;;
            4) run_report || true ;;
            5)
                run_discover && run_tcp_2phase && run_udp_tactical && run_report || true
                ;;
            6)
                if [[ "$STEALTH" == true ]]; then STEALTH=false; else STEALTH=true; fi
                ;;
            0) break ;;
            *) echo -e "${RED}[!] Opción inválida.${NC}" ;;
        esac
    done
}

# --- Parseo de argumentos ---

while [[ $# -gt 0 ]]; do
    case "$1" in
        -d|--discover) DO_DISCOVER=true; shift ;;
        -t|--tcp)      DO_TCP=true; shift ;;
        -u|--udp)      DO_UDP=true; shift ;;
        -r|--report)   DO_REPORT=true; shift ;;
        -a|--all)      DO_DISCOVER=true; DO_TCP=true; DO_UDP=true; DO_REPORT=true; shift ;;
        -s|--stealth)  STEALTH=true; shift ;;
        -p|--project)
            if [[ -z "${2:-}" ]]; then
                echo -e "${RED}[!] Falta la ruta después de $1${NC}"
                exit 1
            fi
            PROJECT_DIR="$2"; shift 2 ;;
        -h|--help)     usage; exit 0 ;;
        *)
            echo -e "${RED}[!] Opción desconocida: $1${NC}"
            usage
            exit 1 ;;
    esac
done

check_dependencies
init_paths

if [[ "$DO_DISCOVER" == false && "$DO_TCP" == false && "$DO_UDP" == false && "$DO_REPORT" == false ]]; then
    show_menu
else
    [[ "$DO_DISCOVER" == true ]] && run_discover
    [[ "$DO_TCP" == true ]]      && run_tcp_2phase
    [[ "$DO_UDP" == true ]]      && run_udp_tactical
    [[ "$DO_REPORT" == true ]]   && run_report
fi
