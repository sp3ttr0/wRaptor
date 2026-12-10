#!/usr/bin/env bash
# Kali/Parrot dependency installer. Run as your normal user: ./install.sh
set -Eeuo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

log() { printf '\n[wRaptor] %s\n' "$*"; }
die() { printf '\n[wRaptor] ERROR: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage: ./install.sh
Installs wRaptor dependencies on Kali Linux or Parrot OS, installs Nuclei
templates, then runs --check-tools for all nine modules without scanning.
APT operations use sudo when needed. Python packages and upstream fallback
binaries are installed in this project's .venv/.tools directories.
After installation: source .venv/bin/activate
HELP
}
apt_install() { "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"; }
package_available() {
    apt-cache policy "$1" | awk '/Candidate:/ {found=1; if ($2 != "(none)") available=1} END {exit !(found && available)}'
}
install_distro_tool() {
    local executable="$1" package
    shift
    for package in "$@"; do
        if package_available "$package"; then
            log "Installing distro package: $package"
            apt_install "$package"
            return
        fi
    done
    # Preserve a working upstream installation if the distro lacks its package.
    if command -v "$executable" >/dev/null; then
        log "Using existing $executable: $(command -v "$executable")"
        return
    fi
    if [[ "$executable" == testssl ]] && command -v testssl.sh >/dev/null; then return; fi
    die "No package or executable found for $executable. Check your official Kali/Parrot apt sources."
}

install_fixed_testssl() {
    # Upstream stable-branch fix for the TLS 1.3 post-handshake ticket race (#3188).
    local revision='216827365345f8abdb97c177636809a10e64fbe5'
    local checkout="$SCRIPT_DIR/.tools/testssl"
    log 'Installing pinned upstream testssl with the TLS 1.3 session-ticket fix'
    if [[ ! -d "$checkout/.git" ]]; then
        [[ ! -e "$checkout" ]] || die 'Unmanaged .tools/testssl exists; move it aside before installing.'
        mkdir -p "$SCRIPT_DIR/.tools"
        git clone --no-checkout --depth 1 --single-branch --branch 3.2 https://github.com/testssl/testssl.sh.git "$checkout"
    fi
    if ! git -C "$checkout" cat-file -e "$revision^{commit}" 2>/dev/null; then
        git -C "$checkout" fetch --depth 1 https://github.com/testssl/testssl.sh.git "$revision"
    fi
    git -C "$checkout" checkout --detach "$revision"
    [[ "$(git -C "$checkout" rev-parse HEAD)" == "$revision" ]] || die 'testssl revision verification failed.'
    [[ -x "$checkout/testssl.sh" ]] || die 'Pinned testssl executable is missing.'
    log 'Applying bounded TLS record reassembly for fragmented socket responses'
    "$PYTHON" - "$checkout/testssl.sh" <<'TLS_RECORD_PATCH'
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
marker = '# WebRaptor TLS record reassembly v1'
helper = r'''
# WebRaptor TLS record reassembly v1
# TCP reads may end inside a TLS header/body, including a HelloRetryRequest.
# Preserve generic sockread behaviour for non-TLS/vulnerability probes.
sockread_tls_complete() {
     local limit="$1" maxsleep="${2:-$MAX_WAITSOCK}"
     local deadline=$((SECONDS + maxsleep)) status hex chunk header kind major
     local -i offset available length missing remaining received
     local only_ccs
     sockread "$limit" "$maxsleep"
     status=$?
     [[ $status -eq 0 ]] || return "$status"
     while true; do
          hex=$(hexdump -v -e '1/1 "%02x"' "$SOCK_REPLY_FILE")
          received=$((${#hex} / 2))
          [[ $received -gt 0 && $received -lt $limit ]] || break
          offset=0; missing=0; only_ccs=true
          while [[ $offset -lt $received ]]; do
               header="${hex:$((offset * 2)):10}"
               kind="${header:0:2}"; major="${header:2:2}"
               case "$kind" in 14|15|16|17|18) ;; *) return 0 ;; esac
               [[ -z "$major" || "$major" == 03 ]] || return 0
               available=$((received - offset))
               if [[ $available -lt 5 ]]; then
                    missing=$((5 - available)); break
               fi
               length=$((16#${header:6:4}))
               # TLSCiphertext is bounded; malformed lengths remain parser errors.
               [[ $length -le 18432 ]] || return 0
               [[ "$kind" == 14 ]] || only_ccs=false
               if [[ $available -lt $((5 + length)) ]]; then
                    missing=$((5 + length - available)); break
               fi
               offset=$((offset + 5 + length))
          done
          if [[ $missing -eq 0 ]]; then
               # A compatibility CCS can arrive before the actual ServerHello.
               "$only_ccs" && missing=5 || break
          fi
          [[ $((received + missing)) -le $limit ]] || break
          remaining=$((deadline - SECONDS))
          [[ $remaining -gt 0 ]] || return 3
          chunk=$(mktemp "$TEMPDIR/ddrecord.XXXXXX") || return 7
          dd bs="$((limit - received))" count=1 of="$chunk" <&5 2>/dev/null &
          wait_kill $! "$remaining"
          status=$?
          if [[ -s "$chunk" ]]; then
               cat "$chunk" >> "$SOCK_REPLY_FILE"
          else
               rm -f "$chunk"
               return "$status"
          fi
          rm -f "$chunk"
          # Inspect collected bytes before treating a boundary-time poll as a timeout.
     done
     return 0
}

'''
if marker not in source:
    anchor = 'tls_sockets() {\n'
    if source.count(anchor) != 1:
        raise SystemExit('Unexpected testssl source: TLS reader patch not applied')
    # Initial server reply and the reply after a HelloRetryRequest both need framing.
    for start, end in [('resend_if_hello_retry_request() {', '\n# arg1: TLS version low byte'),
                       ('tls_sockets() {', '\n# ')] :
        begin = source.index(start)
        finish = source.index(end, begin + len(start))
        block = source[begin:finish]
        if 'sockread 32768' not in block:
            raise SystemExit('Unexpected testssl source: TLS read site missing')
        block = block.replace('sockread 32768', 'sockread_tls_complete 32768')
        source = source[:begin] + block + source[finish:]
    source = source.replace(anchor, helper + anchor, 1)
    path.write_text(source)
if source.count(marker) != 1 or source.count('sockread_tls_complete 32768') < 2:
    raise SystemExit('testssl TLS reader patch validation failed')
TLS_RECORD_PATCH
    bash -n "$checkout/testssl.sh"
    printf '#!/usr/bin/env bash\nexec %q "$@"\n' "$checkout/testssl.sh" > "$SCRIPT_DIR/.venv/bin/testssl"
    chmod +x "$SCRIPT_DIR/.venv/bin/testssl"
}

go_compatible() {
    command -v go >/dev/null && "$PYTHON" -c '
import re,subprocess,sys
version=subprocess.check_output(["go","env","GOVERSION"],text=True).strip()
match=re.match(r"go(\d+)\.(\d+)",version)
sys.exit(0 if match and tuple(map(int,match.groups())) >= (1,21) else 1)
'
}
ensure_go() {
    if go_compatible; then return; fi
    if package_available golang-go; then
        log 'Installing the distro Go toolchain'
        apt_install golang-go
        hash -r
        if go_compatible; then return; fi
    fi
    log 'Installing the current stable Go toolchain from go.dev (SHA256 verified)'
    # Download metadata and the matching official Linux archive without executing
    # remote shell scripts, and never replace a system Go installation.
    "$PYTHON" - "$SCRIPT_DIR/.tools" <<'PY'
import hashlib,json,os,platform,re,sys,tarfile,tempfile,urllib.request
from pathlib import Path
root=Path(sys.argv[1]); root.mkdir(parents=True,exist_ok=True)
arch={'x86_64':'amd64','aarch64':'arm64','arm64':'arm64','i386':'386','i686':'386',
      'armv7l':'armv6l','armv6l':'armv6l','ppc64le':'ppc64le','s390x':'s390x','riscv64':'riscv64'}.get(platform.machine())
if not arch: raise SystemExit('Unsupported Go architecture: '+platform.machine())
with urllib.request.urlopen('https://go.dev/dl/?mode=json',timeout=60) as response:
    releases=json.load(response)
release=next(r for r in releases if r.get('stable'))
version=release['version']
if not re.fullmatch(r'go\d+\.\d+(?:\.\d+)?',version): raise SystemExit('Unexpected Go release version')
asset=next((f for f in release['files'] if f['os']=='linux' and f['arch']==arch and f['kind']=='archive'),None)
if asset is None: raise SystemExit('No official Go Linux archive for '+arch)
filename=asset['filename']
if not re.fullmatch(r'go[\w.\-]+\.tar\.gz',filename): raise SystemExit('Unexpected Go archive name')
parent=root/'go'/version
stamp=parent/'archive.sha256'
cached=(parent/'go/bin/go').is_file() and stamp.is_file() and stamp.read_text().strip()==asset['sha256']
if not cached:
    parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='webraptor-go-') as temp:
        archive=Path(temp)/filename
        with urllib.request.urlopen('https://go.dev/dl/'+filename,timeout=120) as response, archive.open('wb') as output:
            while True:
                block=response.read(1024*1024)
                if not block: break
                output.write(block)
        digest=hashlib.sha256()
        with archive.open('rb') as stream:
            for block in iter(lambda:stream.read(1024*1024),b''): digest.update(block)
        if digest.hexdigest()!=asset['sha256']: raise SystemExit('Go archive SHA256 mismatch')
        with tarfile.open(archive) as bundle:
            for member in bundle.getmembers():
                parts=Path(member.name).parts
                if not parts or parts[0]!='go' or '..' in parts or member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                    raise SystemExit('Unsafe Go archive member')
            bundle.extractall(parent)
        stamp.write_text(asset['sha256']+'\n')
(root/'go-path').write_text(str(parent/'go/bin')+'\n')
print('Installed '+version+' for Linux '+arch)
PY
    export PATH="$(cat "$SCRIPT_DIR/.tools/go-path"):$PATH"
}
install_go_tool() {
    local executable="$1" module="$2"
    if package_available "$executable"; then apt_install "$executable"; return; fi
    if command -v "$executable" >/dev/null; then
        log "Using existing $executable: $(command -v "$executable")"
        return
    fi
    ensure_go
    log "Building $executable from its official Go module"
    GOBIN="$SCRIPT_DIR/.venv/bin" GOTOOLCHAIN=auto go install "$module"
}
install_compatible_katana() {
    # Some Kali/Parrot packages lack -mdp (maximum pages). Never drop the limit.
    if "$PYTHON" "$SCRIPT_DIR/webraptor.py" --check-tools --modules katana; then
        log 'Existing Katana supports all required options'
        return
    fi
    ensure_go
    log 'Installing compatible managed Katana v1.8.0 (includes -mdp)'
    mkdir -p "$SCRIPT_DIR/.tools/katana/bin"
    GOBIN="$SCRIPT_DIR/.tools/katana/bin" GOTOOLCHAIN=auto go install github.com/projectdiscovery/katana/cmd/katana@v1.8.0
    "$PYTHON" "$SCRIPT_DIR/webraptor.py" --check-tools --modules katana || die 'Managed Katana failed its capability check.'
}
finish_install() {
log 'Installing/updating Nuclei templates (no target scan)'
nuclei -update-templates
log 'Checking all nine scanner versions and required CLI flags'
if ! "$PYTHON" "$SCRIPT_DIR/webraptor.py" --check-tools --modules curl,whatweb,nikto,waybackurls,ffuf,katana,nuclei,testssl,sslscan; then
    die 'One or more scanner checks failed. Review the version/flag diagnostics above; installation is not verified.'
fi
log 'All nine modules passed --check-tools.'
printf 'Next steps:\n  source %q\n  python %q --help\n' "$SCRIPT_DIR/.venv/bin/activate" "$SCRIPT_DIR/webraptor.py"

}

main() {
export LC_ALL=C
if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then usage; exit 0; fi
[[ $# == 0 ]] || die 'Unknown argument; use --help.'
[[ "$(uname -s)" == Linux ]] || die 'This installer supports Kali Linux and Parrot OS, not macOS. No changes made.'
[[ -r /etc/os-release ]] || die '/etc/os-release is unavailable.'
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}" in kali|parrot) ;; *) die "Unsupported distribution: ${ID:-unknown}. Use Kali or Parrot." ;; esac
command -v apt-get >/dev/null || die 'apt-get is required.'
[[ -f "$SCRIPT_DIR/webraptor.py" && -f "$SCRIPT_DIR/requirements.txt" ]] || die 'Keep install.sh beside webraptor.py and requirements.txt.'

# Avoid leaving a normal user's checkout and environment owned by root when
# they invoke sudo ./install.sh. Only package installation needs elevation.
if [[ $EUID == 0 && -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
    exec sudo -H -u "$SUDO_USER" -- bash "$SCRIPT_DIR/install.sh"
fi
SUDO=()
if [[ $EUID != 0 ]]; then
    command -v sudo >/dev/null || die 'Install sudo or run this script as root.'
    SUDO=(sudo)
    sudo -v
fi
trap 'printf "\n[wRaptor] Installation stopped at line %s (exit %s). Fix the reported error and rerun ./install.sh.\n" "$LINENO" "$?" >&2' ERR
export PATH="$SCRIPT_DIR/.venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

log "Installing dependencies on ${PRETTY_NAME:-$ID}"
"${SUDO[@]}" apt-get update
apt_install ca-certificates python3 python3-venv python3-pip curl git \
    ruby \
    perl libnet-ssleay-perl libio-socket-ssl-perl libjson-perl \
    bash openssl dnsutils bsdextrautils procps build-essential pkg-config
python3 -c 'import sys; assert sys.version_info >= (3, 9), "Python 3.9 or later is required"'
if [[ -e "$SCRIPT_DIR/.venv" && ! -f "$SCRIPT_DIR/.venv/pyvenv.cfg" ]]; then
    die '.venv already exists but is not a Python virtual environment; move it aside and rerun.'
fi
python3 -m venv "$SCRIPT_DIR/.venv"
PYTHON="$SCRIPT_DIR/.venv/bin/python"
"$PYTHON" -c 'import sys; assert sys.platform == "linux", "Existing .venv is not a Linux environment; recreate it on this host"'
"$PYTHON" -m pip install --upgrade pip
"$PYTHON" -m pip install -r "$SCRIPT_DIR/requirements.txt"

install_distro_tool whatweb whatweb
install_distro_tool nikto nikto
install_distro_tool testssl testssl.sh testssl
install_fixed_testssl
install_distro_tool sslscan sslscan
install_distro_tool ffuf ffuf
apt_install dirb  # Provides the default content-discovery wordlist.
[[ -r /usr/share/dirb/wordlists/common.txt ]] || die 'Default ffuf wordlist is missing after installing dirb.'

install_compatible_katana
install_go_tool waybackurls github.com/tomnomnom/waybackurls@latest
install_go_tool nuclei github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
hash -r
finish_install

}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
