#!/usr/bin/env bash
# install-ctf-toolchain.sh - provision CTF tooling on macOS, in tiers.
#
# Why tiers: a web CTF does not need angr, and installing 50+ packages to solve
# five challenges wastes an hour. Install the categories you are actually
# playing.
#
# Three backends, chosen per tool because macOS forces the choice:
#   brew  - CLI binaries
#   venv  - Python packages, into a dedicated venv. NOT system python:
#           PEP 668 marks Homebrew/system python as externally managed, so
#           `pip install` there fails by design.
#   gem   - the two Ruby tools with no good substitute (zsteg, one_gadget)
#
# Apple Silicon notes baked in:
#   * gdb does not work well on arm64 macOS. lldb ships with Xcode CLT and is
#     the local debugger. For gdb+pwndbg and Linux-native execution, use the
#     Docker sandbox (see --docker / sandbox/Dockerfile).
#   * pwn challenges target Linux glibc. Exploits developed against macOS libc
#     will not transfer. Treat Docker as REQUIRED for the pwn tier, not optional.
#
# Registry policy: this script runs plain `brew install` / `pip install` with NO
# registry or index overrides, so whatever proxy/registry your machine is
# configured for is used. If an install fails with 403/404, that is reported -
# it is NOT retried against a public mirror, and no wheels are fetched by hand.
#
# Usage:
#   install-ctf-toolchain.sh --check                 # report only, install nothing
#   install-ctf-toolchain.sh --tier core
#   install-ctf-toolchain.sh --tier web,forensics
#   install-ctf-toolchain.sh --all
#   install-ctf-toolchain.sh --tier pwn --docker     # also build the Linux sandbox
#   install-ctf-toolchain.sh --venv ~/.parvsec/ctf-venv

set -uo pipefail

VENV="${PARVSEC_CTF_VENV:-$HOME/.parvsec/ctf-venv}"
PIPERR=$(mktemp); trap 'rm -f "$PIPERR"' EXIT
TIERS=""
CHECK_ONLY=0
DO_DOCKER=0
ALL=0

# ---- tool tables (bash 3.2 compatible: plain strings) ----------------------
BREW_core="coreutils binutils jq openssl@3 p7zip unzip wget gnu-sed moreutils xz"
PIP_core="requests"

BREW_web="sqlmap ffuf nmap httpie"
PIP_web="beautifulsoup4 lxml pyjwt httpx"
GO_web="github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"

BREW_crypto=""
PIP_crypto="pycryptodome sympy gmpy2 z3-solver primefac pwntools"

BREW_rev="radare2 upx apktool jadx"
CASK_rev="ghidra"
PIP_rev="capstone unicorn angr"

BREW_pwn="patchelf"
PIP_pwn="pwntools ROPgadget capstone unicorn"
GEM_pwn="one_gadget"

BREW_forensics="exiftool binwalk foremost sleuthkit testdisk tesseract zbar sox ffmpeg john-jumbo hashcat wireshark"
# steghide: no macOS formula; stegoveritas (pip) covers the same use case
PIP_forensics="volatility3 oletools stegoveritas pypdf"
GEM_forensics="zsteg"

BREW_misc="imagemagick qrencode tree"
PIP_misc="pyzbar pillow numpy"

ALL_TIERS="core web crypto rev pwn forensics misc"

# ---- args -----------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --tier)   [ $# -ge 2 ] || { echo "--tier requires a value" >&2; exit 2; }
              TIERS="$2"; shift 2 ;;
    --all)    ALL=1; shift ;;
    --check)  CHECK_ONLY=1; shift ;;
    --docker) DO_DOCKER=1; shift ;;
    --venv)   [ $# -ge 2 ] || { echo "--venv requires a value" >&2; exit 2; }
              VENV="$2"; shift 2 ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

[ "$ALL" -eq 1 ] && TIERS="$ALL_TIERS"
[ -z "$TIERS" ] && TIERS="core"
TIERS=$(echo "$TIERS" | tr ',' ' ')

# ---- preflight ------------------------------------------------------------
UNAME=$(uname -s)
ARCH=$(uname -m)
echo "platform: $UNAME/$ARCH"
if [ "$UNAME" != "Darwin" ]; then
  echo "NOTE: written for macOS. On Linux, use your package manager and skip brew."
fi

have() { command -v "$1" >/dev/null 2>&1; }

if ! have brew; then
  echo "MISSING: Homebrew. Install it first: https://brew.sh"
  echo "  (this script will not install Homebrew for you)"
  [ "$CHECK_ONLY" -eq 0 ] && exit 1
fi
have python3 || { echo "MISSING: python3"; [ "$CHECK_ONLY" -eq 0 ] && exit 1; }

if have gem; then GEM_OK=1; else GEM_OK=0; fi
if have docker; then DOCKER_OK=1; else DOCKER_OK=0; fi
if have go; then GO_OK=1; else GO_OK=0; fi

# ---- resolve requested package sets ---------------------------------------
BREWS=""; CASKS=""; PIPS=""; GEMS=""; GOS=""
for t in $TIERS; do
  case " $ALL_TIERS " in *" $t "*) ;; *) echo "unknown tier: $t (valid: $ALL_TIERS)" >&2; exit 2 ;; esac
  eval "BREWS=\"\$BREWS \${BREW_$t:-}\""
  eval "CASKS=\"\$CASKS \${CASK_$t:-}\""
  eval "PIPS=\"\$PIPS \${PIP_$t:-}\""
  eval "GEMS=\"\$GEMS \${GEM_$t:-}\""
  eval "GOS=\"\$GOS \${GO_$t:-}\""
done
# de-duplicate
BREWS=$(echo $BREWS | tr ' ' '\n' | sort -u | tr '\n' ' ')
CASKS=$(echo $CASKS | tr ' ' '\n' | sort -u | tr '\n' ' ')
PIPS=$(echo $PIPS  | tr ' ' '\n' | sort -u | tr '\n' ' ')
GEMS=$(echo $GEMS  | tr ' ' '\n' | sort -u | tr '\n' ' ')
GOS=$(echo $GOS    | tr ' ' '\n' | sort -u | tr '\n' ' ')

echo "tiers:  $TIERS"
echo "brew:   $(echo $BREWS | wc -w | tr -d ' ') formulae, $(echo $CASKS | wc -w | tr -d ' ') casks"
echo "python: $(echo $PIPS  | wc -w | tr -d ' ') packages -> $VENV"
echo "gem:    $(echo $GEMS  | wc -w | tr -d ' ') gems"
echo "go:     $(echo $GOS   | wc -w | tr -d ' ') packages"
echo

# ---- check mode -----------------------------------------------------------
report_missing() {
  local missing=""
  for b in $BREWS; do
    # a tool already on PATH counts as present even if brew did not install it
    bin=$(echo "$b" | sed -e 's/@.*//' -e 's/^john-jumbo$/john/' -e 's/^wireshark$/tshark/' -e 's/^gnu-sed$/gsed/' -e 's/^binutils$/objdump/' -e 's/^coreutils$/gtimeout/' -e 's/^p7zip$/7z/' -e 's/^openssl$/openssl/' -e 's/^moreutils$/sponge/' -e 's/^zbar$/zbarimg/')
    if have "$bin" || brew list --formula "$b" >/dev/null 2>&1; then :; else missing="$missing $b"; fi
  done
  echo "brew missing:$([ -n "$missing" ] && echo "$missing" || echo " none")"
  local cmissing=""
  for c in $CASKS; do
    if brew list --cask "$c" >/dev/null 2>&1; then :; else cmissing="$cmissing $c"; fi
  done
  echo "cask missing:$([ -n "$cmissing" ] && echo "$cmissing" || echo " none")"
  if [ -x "$VENV/bin/python" ]; then
    local pm=""
    for p in $PIPS; do
      # Map PyPI name -> importable module name for common mismatches
      iname=$(echo "${p%%[<>=]*}" | tr '-' '_' | tr '[:upper:]' '[:lower:]')
      case "$iname" in
        beautifulsoup4) iname="bs4" ;;
        pillow) iname="PIL" ;;
        pwntools) iname="pwn" ;;
        pycryptodome) iname="Crypto" ;;
        pyjwt) iname="jwt" ;;
        z3_solver) iname="z3" ;;
        pypdf) iname="pypdf" ;;
        stegoveritas) iname="stegoveritas" ;;
      esac
      "$VENV/bin/python" -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('$iname') else 1)" 2>/dev/null || pm="$pm $p"
    done
    echo "python missing (approx):$([ -n "$pm" ] && echo "$pm" || echo " none")"
  else
    echo "python venv not created yet: $VENV"
  fi
  if [ -n "$(echo $GOS | tr -d ' ')" ]; then
    local gm=""
    for g in $GOS; do
      bin=$(basename "${g%%@*}" | sed 's|.*/||')
      have "$bin" || gm="$gm $bin"
    done
    echo "go missing:$([ -n "$gm" ] && echo "$gm" || echo " none")"
  fi
  echo "go:     $([ "$GO_OK" -eq 1 ] && echo present || echo 'MISSING - needed for interactsh')"
  echo "docker: $([ "$DOCKER_OK" -eq 1 ] && echo present || echo 'MISSING - required for the pwn tier')"
  echo "lldb:   $(have lldb && echo present || echo 'MISSING - install Xcode command line tools')"
}

if [ "$CHECK_ONLY" -eq 1 ]; then
  report_missing
  exit 0
fi

# ---- install: brew --------------------------------------------------------
FAILED=""
if [ -n "$(echo $BREWS | tr -d ' ')" ]; then
  echo "=== brew ==="
  for b in $BREWS; do
    bin=$(echo "$b" | sed -e 's/@.*//' -e 's/^john-jumbo$/john/' -e 's/^wireshark$/tshark/' -e 's/^gnu-sed$/gsed/' -e 's/^binutils$/objdump/' -e 's/^coreutils$/gtimeout/' -e 's/^p7zip$/7z/' -e 's/^moreutils$/sponge/' -e 's/^zbar$/zbarimg/')
    if have "$bin" || brew list --formula "$b" >/dev/null 2>&1; then
      echo "  ok      $b"
    else
      printf "  install %s ... " "$b"
      if brew install "$b" >/dev/null 2>&1; then echo "done"; else echo "FAILED"; FAILED="$FAILED brew:$b"; fi
    fi
  done
fi

# ---- install: brew casks --------------------------------------------------
if [ -n "$(echo $CASKS | tr -d ' ')" ]; then
  echo "=== brew casks ==="
  for c in $CASKS; do
    if brew list --cask "$c" >/dev/null 2>&1; then
      echo "  ok      $c"
    else
      printf "  install %s ... " "$c"
      if brew install --cask "$c" >/dev/null 2>&1; then echo "done"; else echo "FAILED"; FAILED="$FAILED cask:$c"; fi
    fi
  done
fi

# ---- install: python venv -------------------------------------------------
if [ -n "$(echo $PIPS | tr -d ' ')" ]; then
  echo "=== python venv ==="
  if [ ! -x "$VENV/bin/python" ]; then
    mkdir -p "$(dirname "$VENV")"
    python3 -m venv "$VENV" || { echo "  venv creation FAILED"; FAILED="$FAILED venv"; }
  fi
  if [ -x "$VENV/bin/pip" ]; then
    # no --index-url / --extra-index-url: use the machine's configured registry
    for p in $PIPS; do
      printf "  install %s ... " "$p"
      if "$VENV/bin/pip" install --quiet --upgrade "$p" 2>"$PIPERR"; then
        echo "done"
      else
        echo "FAILED"; FAILED="$FAILED pip:$p"
        tail -2 "$PIPERR" | sed 's/^/      /'
      fi
    done
  fi
fi

# ---- install: gems --------------------------------------------------------
if [ -n "$(echo $GEMS | tr -d ' ')" ]; then
  echo "=== gem ==="
  if [ "$GEM_OK" -eq 1 ]; then
    for g in $GEMS; do
      printf "  install %s ... " "$g"
      if gem install --user-install "$g" >/dev/null 2>&1; then echo "done"; else echo "FAILED"; FAILED="$FAILED gem:$g"; fi
    done
  else
    echo "  gem not available - skipping $GEMS"
  fi
fi

# ---- install: go packages ------------------------------------------------
if [ -n "$(echo $GOS | tr -d ' ')" ]; then
  echo "=== go ==="
  if [ "$GO_OK" -eq 1 ]; then
    for g in $GOS; do
      bin=$(basename "${g%%@*}" | sed 's|.*/||')
      if have "$bin"; then
        echo "  ok      $bin"
      else
        printf "  install %s ... " "$bin"
        if go install "$g" >/dev/null 2>&1; then echo "done"; else echo "FAILED"; FAILED="$FAILED go:$bin"; fi
      fi
    done
  else
    echo "  go not available - skipping Go packages (install Go first: brew install go)"
  fi
fi

# ---- docker sandbox -------------------------------------------------------
if [ "$DO_DOCKER" -eq 1 ]; then
  echo "=== docker sandbox ==="
  if [ "$DOCKER_OK" -eq 1 ]; then
    SBX="$(cd "$(dirname "$0")/.." && pwd)/sandbox"
    if [ -f "$SBX/Dockerfile" ]; then
      docker build -t parvsec-ctf:latest "$SBX" && echo "  built parvsec-ctf:latest" \
        || { echo "  build FAILED"; FAILED="$FAILED docker-build"; }
    else
      echo "  no sandbox/Dockerfile found at $SBX"
    fi
  else
    echo "  docker not installed - install Docker Desktop or colima"
  fi
fi

# ---- summary --------------------------------------------------------------
echo
mkdir -p "$HOME/.parvsec"
cat > "$HOME/.parvsec/ctf-toolchain.json" <<JSON
{
  "installed_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "platform": "$UNAME/$ARCH",
  "tiers": "$TIERS",
  "venv": "$VENV",
  "failed": "$(echo $FAILED | sed 's/^ *//')"
}
JSON

if [ -n "$FAILED" ]; then
  echo "SOME INSTALLS FAILED:$FAILED"
  echo
  echo "If a pip/brew install failed with HTTP 403 or 404, that is most likely your"
  echo "network's package firewall blocking or not indexing the package - not a"
  echo "broken script. Do NOT switch registries or download wheels by hand."
  echo "Report the blocked package to whoever runs the proxy."
  echo
  echo "Everything that did install is usable; re-run for just the failed tier later."
else
  echo "toolchain ready."
fi

echo

# Persist env vars so future sessions auto-resolve them
ENV_FILE="$HOME/.parvsec/env.sh"
mkdir -p "$(dirname "$ENV_FILE")"
touch "$ENV_FILE"
grep -q "PARVSEC_CTF_VENV" "$ENV_FILE" 2>/dev/null \
  || echo "export PARVSEC_CTF_VENV=$VENV" >> "$ENV_FILE"
grep -q "PARVSEC_CTF_VENV.*PATH" "$ENV_FILE" 2>/dev/null \
  || echo "export PATH=\"$VENV/bin:\$PATH\"" >> "$ENV_FILE"

echo "Persisted to $ENV_FILE (auto-sourced by the orchestrator):"
echo "  export PARVSEC_CTF_VENV=$VENV"
echo "  export PATH=\"$VENV/bin:\$PATH\""
[ "$DOCKER_OK" -eq 1 ] && echo "Run untrusted challenge binaries in the sandbox, never on the host:"
[ "$DOCKER_OK" -eq 1 ] && echo "  docker run --rm -it --network none -v \"\$PWD:/work\" parvsec-ctf:latest"
exit 0
