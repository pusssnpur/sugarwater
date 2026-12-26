#!/bin/bash
# Cyanide Offset Finder wrapper.
# Vendored from c22dev's OffsetFinder2 (GPLv3, see LICENSE.txt) and extended
# to apply the generated Terminus row and Cyanide's allproc anchor directly.

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
PY="${PYTHON:-python3}"
TEMPLATES="${OFFSET_FINDER_TEMPLATES:-$REPO_ROOT/Cyanide/terminus/resources}"
PROFILES="$HERE/terminus/device_profiles"
OUTDIR="$HERE/offsets"

usage() {
    cat <<'EOF'
usage: bash run.sh [IPSW URL | kernelcache.raw | txt file of IPSW URLs] [options]

options run.sh takes itself:
  --device <id>     product type (iPhone19,2); only for a local kernelcache or
                    an IPSW that holds several kernelcaches
  --build <build>   build id (24A446); only for a local kernelcache
  --version <ver>   iOS version, only for the output file name
  --evidence <json> device profile evidence JSON
  -o, --out <dir>   where the .h goes (default: tools/offset_finder/offsets/)
  --apply           also update Cyanide's target_profile.m and generated
                    allproc/kernproc header in this checkout
  --allproc <addr>  manually supply the allproc static address
  --kernproc <addr> manually supply the kernproc static address (optional)
  --no-allproc      allow --apply without an allproc anchor
  --verbose         print every allproc candidate while looking for the anchor

anything else goes to terminus_profile.py (try --help there)
EOF
}

echo "Offset Finder for Terminus - based on OffsetFinder2 by c22dev"
echo "Credits: Revealer-team (Terminus), c22dev (OffsetFinder2)"

INPUT=""
DEVICE=""
BUILD=""
VERSION=""
EVIDENCE=""
OUTDIR="$REPO_ROOT/tools/offset_finder/offsets"
APPLY=0
EXTRA=()

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --device|--machine) DEVICE="$2"; shift 2 ;;
        --build) BUILD="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --evidence) EVIDENCE="$2"; shift 2 ;;
        -o|--out) OUTDIR="$2"; shift 2 ;;
        --apply) APPLY=1; shift ;;
        --allproc|--kernproc) EXTRA+=("$1" "$2"); shift 2 ;;
        --no-allproc|--no-kernproc|--verbose) EXTRA+=("$1"); shift ;;
        --) shift; break ;;
        --soc|--read-sink|--write-sink|--read-post-object-link-offset|\
        --exact-bind-vector-offset|--read-template|--zero-template|--scratch|\
        --trace-ring|--trace-ring-base|--trace-ring-counter|--capabilities)
            EXTRA+=("$1" "$2"); shift 2 ;;
        --no-bulk) EXTRA+=("$1"); shift ;;
        --*=*) EXTRA+=("$1"); shift ;;
        -*) echo "error: unknown option $1 (see --help)" >&2; exit 1 ;;
        *) INPUT="$1"; shift ;;
    esac
done

if [ -z "$INPUT" ]; then
    read -r -p "Enter the IPSW URL or the path to a kernelcache: " INPUT
fi

case "$INPUT" in
    *.txt|*.TXT)
        if [ -f "$INPUT" ]; then
            status=0
            while IFS= read -r line || [ -n "$line" ]; do
                [ -z "$line" ] && continue
                args=("$line")
                [ -n "$DEVICE" ] && args+=(--device "$DEVICE")
                [ -n "$VERSION" ] && args+=(--version "$VERSION")
                [ -n "$EVIDENCE" ] && args+=(--evidence "$EVIDENCE")
                args+=(-o "$OUTDIR")
                [ "$APPLY" -eq 1 ] && args+=(--apply)
                args+=("${EXTRA[@]}")
                bash "$0" "${args[@]}" || status=1
            done < "$INPUT"
            exit $status
        fi
        ;;
esac

TEMP_DIR=""
if case "$INPUT" in http://*|https://*) true ;; *) false ;; esac; then
    if ! command -v ipsw >/dev/null 2>&1; then
        echo "error: the ipsw CLI is needed for IPSW URLs (brew install blacktop/tap/ipsw)" >&2
        exit 1
    fi
    TEMP_DIR="$(mktemp -d)"
    echo "Extracting kernelcache from the IPSW (HTTP ranges, no full download)..."
    IPFW=()
    [ -n "$DEVICE" ] && IPFW+=(--device "$DEVICE")
    if ! ipsw extract --kernel --remote "${IPFW[@]}" -o "$TEMP_DIR" "$INPUT" >/dev/null 2>&1; then
        rm -rf "$TEMP_DIR"
        echo "error: ipsw could not extract the kernelcache from that URL" >&2
        exit 1
    fi
    FOUND="$(find "$TEMP_DIR" -type f -name 'kernelcache.release.*' | sort)"
    COUNT="$(printf '%s\n' "$FOUND" | grep -c . || true)"
    if [ "$COUNT" -ne 1 ]; then
        rm -rf "$TEMP_DIR"
        echo "error: found $COUNT kernelcaches in this IPSW; pass --device <identifier>" >&2
        exit 1
    fi
    KC="$FOUND"
    BASEDIR="$(basename "$(dirname "$KC")")"
    BUILD="${BUILD:-${BASEDIR%%__*}}"
    DEVICE="${DEVICE:-${BASEDIR#*__}}"
    case "$DEVICE" in
        *_*)
            rm -rf "$TEMP_DIR"
            echo "error: this IPSW shares one kernelcache between several devices ($DEVICE)" >&2
            echo "       pass --device <identifier> (e.g. ${DEVICE%%_*}) to pick one" >&2
            exit 1
            ;;
    esac
    if [ -z "$VERSION" ]; then
        VERSION="$(basename "$INPUT" | sed -n 's/.*_\([0-9][0-9.]*\)_\([0-9A-Za-z]*\)_Restore\.ipsw$/\1/p')"
    fi
else
    if [ ! -f "$INPUT" ]; then
        rm -rf "$TEMP_DIR"
        echo "error: no such file: $INPUT" >&2
        exit 1
    fi
    KC="$INPUT"
fi

if [ -z "$DEVICE" ] || [ -z "$BUILD" ]; then
    rm -rf "$TEMP_DIR"
    echo "error: need --device <identifier> and --build <build> for a local kernelcache" >&2
    exit 1
fi

if [ -z "$EVIDENCE" ]; then
    lc_device="$(printf '%s' "$DEVICE" | tr '[:upper:]' '[:lower:]')"
    lc_build="$(printf '%s' "$BUILD" | tr '[:upper:]' '[:lower:]')"
    for GUESS in "$PROFILES/${lc_device}-${lc_build}.json" \
                 "$REPO_ROOT/tools/terminus/device_profiles/${lc_device}-${lc_build}.json"; do
        if [ -f "$GUESS" ]; then
            EVIDENCE="$GUESS"
            break
        fi
    done
fi

PYARGS=("$HERE/offset_finder.py"
        --kernelcache "$KC"
        --machine "$DEVICE"
        --build "$BUILD"
        --templates "$TEMPLATES"
        --outdir "$OUTDIR"
        --repo-root "$REPO_ROOT")
[ -n "$EVIDENCE" ] && PYARGS+=(--evidence "$EVIDENCE")
[ -n "$VERSION" ] && PYARGS+=(--version "$VERSION")
[ "$APPLY" -eq 1 ] && PYARGS+=(--apply)
PYARGS+=("${EXTRA[@]}")

"$PY" "${PYARGS[@]}"
STATUS=$?
rm -rf "$TEMP_DIR"
exit $STATUS
