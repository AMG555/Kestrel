#!/usr/bin/env bash
# Kestrel local build and start helper.
#
# For the complete, verified installation guide (source, release archive,
# Docker, first login, AI channel setup, upgrades and troubleshooting) see
# INSTALL.md.
#
# This script builds ./cmd/server (not a single file) and starts the resulting
# ./kestrel binary from the repository root. It does not install Python
# packages, create a virtualenv, or override your GOPROXY/GOPRIVATE settings.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

BINARY_NAME="kestrel"
CONFIG_FILE="$ROOT_DIR/config.yaml"
EXAMPLE_CONFIG_FILE="$ROOT_DIR/config.example.yaml"
MIN_GO_MAJOR=1
MIN_GO_MINOR=26

if [ -t 1 ]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    CYAN='\033[0;36m'
    NC='\033[0m'
else
    RED=''
    GREEN=''
    YELLOW=''
    BLUE=''
    CYAN=''
    NC=''
fi

info() { echo -e "${BLUE}==>${NC} $*"; }
success() { echo -e "${GREEN}==>${NC} $*"; }
warning() { echo -e "${YELLOW}warning:${NC} $*" >&2; }
error() { echo -e "${RED}error:${NC} $*" >&2; }

usage() {
    cat <<'EOF'
Usage: ./run.sh [options] [Kestrel flags/args]

Builds ./cmd/server and runs ./kestrel -config <repo>/config.yaml.

Options handled by this script:
  --http                   Force plain HTTP (overrides TLS settings in config.yaml)
  --https                  Force HTTPS (uses configured cert/key or a self-signed cert)
  demo, --demo             Run demo mode (seeds a demo project; plain HTTP)
  doctor, --doctor         Run `kestrel doctor` diagnostics and exit
  --reset-admin-password   Interactively reset the built-in admin password and exit
  -h, --help               Show this help

Without --http/--https the server follows config.yaml. The shipped
config.example.yaml enables TLS with a self-signed certificate on :8080, so a
first run copies it to config.yaml and serves https://127.0.0.1:8080/.

Other flags are passed through to the Kestrel binary, for example:
  ./run.sh --http -scope-file scope.yaml
  ./run.sh doctor
  ./run.sh --reset-admin-password

Prerequisites for a source run: Go 1.26+, a C compiler (CGO for SQLite), and
network access to fetch Go modules if they are not cached. See INSTALL.md.
EOF
}

check_go() {
    if ! command -v go >/dev/null 2>&1; then
        error "Go not found; install Go ${MIN_GO_MAJOR}.${MIN_GO_MINOR}+ from https://go.dev/dl/ (see INSTALL.md)"
        exit 1
    fi

    local raw version major rest minor
    raw="$(go version | awk '{print $3}')"
    version="${raw#go}"
    major="${version%%.*}"
    rest="${version#*.}"
    minor="${rest%%[!0-9]*}"

    if ! [[ "$major" =~ ^[0-9]+$ ]] || ! [[ "$minor" =~ ^[0-9]+$ ]]; then
        error "unable to parse Go version from 'go version' output: $raw"
        exit 1
    fi

    if (( major < MIN_GO_MAJOR || (major == MIN_GO_MAJOR && minor < MIN_GO_MINOR) )); then
        error "Go ${version} is too old; Kestrel requires Go ${MIN_GO_MAJOR}.${MIN_GO_MINOR}+ (see INSTALL.md)"
        exit 1
    fi

    if [ "${CGO_ENABLED:-1}" = "0" ]; then
        error "CGO_ENABLED=0 cannot run Kestrel: the SQLite driver needs CGO. Unset CGO_ENABLED or set CGO_ENABLED=1."
        exit 1
    fi
    if ! command -v gcc >/dev/null 2>&1 && ! command -v clang >/dev/null 2>&1 && ! command -v cc >/dev/null 2>&1; then
        error "No C compiler (gcc/clang/cc) found. Install one for CGO/SQLite, e.g. 'build-essential' on Debian/Ubuntu or Xcode Command Line Tools on macOS (see INSTALL.md)."
        exit 1
    fi

    success "Go check passed: $(go version)"
}

check_config_inputs() {
    if [ ! -f "$CONFIG_FILE" ] && [ ! -f "$EXAMPLE_CONFIG_FILE" ]; then
        error "config.yaml not found and config.example.yaml is missing in $ROOT_DIR"
        info "The server creates config.yaml from config.example.yaml on first start; restore config.example.yaml or pass -config <path>."
        exit 1
    fi
}

need_rebuild() {
    if [ ! -x "$BINARY_NAME" ]; then
        return 0
    fi
    if [ "$BINARY_NAME" -ot go.mod ] || [ "$BINARY_NAME" -ot go.sum ]; then
        return 0
    fi
    if [ -n "$(find cmd internal web/embed.go web/dist -type f -newer "$BINARY_NAME" -print -quit 2>/dev/null)" ]; then
        return 0
    fi
    return 1
}

build_binary() {
    if ! need_rebuild; then
        success "Binary $BINARY_NAME is up to date; skipping build"
        return 0
    fi
    info "Building $BINARY_NAME from ./cmd/server ..."
    if ! go build -o "$BINARY_NAME" ./cmd/server; then
        error "Go build failed"
        exit 1
    fi
    success "Build complete: $ROOT_DIR/$BINARY_NAME"
}

print_banner() {
    local mode="$1"
    echo ""
    echo "=========================================="
    echo "  Kestrel"
    echo "=========================================="
    case "$mode" in
        http) echo "  Mode: plain HTTP (--http)" ;;
        https) echo "  Mode: HTTPS (--https; configured cert or self-signed)" ;;
        demo) echo "  Mode: demo (plain HTTP, seeded project)" ;;
        config) echo "  Mode: follow config.yaml (shipped default: HTTPS self-signed)" ;;
    esac
    echo "  Guide: INSTALL.md"
    echo "=========================================="
    echo ""
}

main() {
    local tls_mode="config"
    local run_doctor=0
    local run_demo=0
    local reset_admin=0
    local forward_args=()

    for arg in "$@"; do
        case "$arg" in
            -h|--help|help)
                usage
                exit 0
                ;;
            --http)
                if [ "$tls_mode" = "https" ]; then
                    error "--http and --https cannot be used together"
                    exit 2
                fi
                tls_mode="http"
                ;;
            --https)
                if [ "$tls_mode" = "http" ]; then
                    error "--http and --https cannot be used together"
                    exit 2
                fi
                tls_mode="https"
                ;;
            --reset-admin-password)
                reset_admin=1
                ;;
            doctor|--doctor)
                run_doctor=1
                ;;
            demo|--demo)
                run_demo=1
                ;;
            *)
                forward_args+=("$arg")
                ;;
        esac
    done

    if [ "$run_demo" -eq 1 ] && [ "$tls_mode" = "https" ]; then
        error "demo mode serves plain HTTP and cannot be combined with --https"
        exit 2
    fi

    check_go
    check_config_inputs

    local cmd=("./$BINARY_NAME" -config "$CONFIG_FILE")
    local i
    for ((i = 0; i < ${#forward_args[@]}; i++)); do
        cmd+=("${forward_args[$i]}")
    done

    if [ "$run_doctor" -eq 1 ]; then
        build_binary
        local doctor_cmd=("./$BINARY_NAME" -config "$CONFIG_FILE" doctor)
        for ((i = 0; i < ${#forward_args[@]}; i++)); do
            doctor_cmd+=("${forward_args[$i]}")
        done
        exec "${doctor_cmd[@]}"
    fi

    if [ "$reset_admin" -eq 1 ]; then
        build_binary
        local reset_cmd=("./$BINARY_NAME" -config "$CONFIG_FILE" --reset-admin-password)
        for ((i = 0; i < ${#forward_args[@]}; i++)); do
            reset_cmd+=("${forward_args[$i]}")
        done
        exec "${reset_cmd[@]}"
    fi

    build_binary
    if [ "$run_demo" -eq 1 ]; then
        print_banner demo
        local demo_cmd=("./$BINARY_NAME" -config "$CONFIG_FILE" demo)
        for ((i = 0; i < ${#forward_args[@]}; i++)); do
            demo_cmd+=("${forward_args[$i]}")
        done
        exec "${demo_cmd[@]}"
    fi

    print_banner "$tls_mode"
    case "$tls_mode" in
        http) cmd+=(--http) ;;
        https) cmd+=(--https) ;;
    esac
    exec "${cmd[@]}"
}

main "$@"
