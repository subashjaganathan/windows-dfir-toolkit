#!/usr/bin/env bash
# Starts a collection from the USB kit:   sudo bash /path/to/stick/start-linux.sh
# 1. Checks every file of the kit.  2. Finds the evidence drive.  3. Collects.  4. Checks again.
# Options: --case ID --investigator NAME --mode quick|full|memory|again|everything --evidence DIR --unattended --check-only
# Exit codes: 0 done, 10 kit was changed, 11 no safe place for the evidence, 12 wrong input,
# 13 the kit was changed during the collection, others from the toolkit.
set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
unset LD_PRELOAD LD_LIBRARY_PATH BASH_ENV ENV CDPATH PYTHONPATH PYTHONHOME PERL5LIB PERL5OPT
unalias -a
export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
ROOT="$(cd "$(dirname "$0")" && pwd -P)"
CASE=""; INV=""; MODE=""; EV=""; ASK=1; ONLY=0
# Colours only on a real screen. NO_COLOR switches them off.
B=""; D=""; G=""; Y=""; R=""; N=""; SCREEN=0
if [ -t 1 ] && [ "${TERM:-dumb}" != dumb ]; then SCREEN=1; [ -n "${NO_COLOR:-}" ] || { B=$'\033[1;36m'; D=$'\033[2m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[1;31m'; N=$'\033[0m'; }; fi
say() { printf '%s\n' "$*"; }
head1() { printf '\n%s%s%s\n' "$B" "$*" "$N"; }
die() { local c="$1"; shift; printf '\n%s[!] %s%s\n' "$R" "$*" "$N" >&2; exit "$c"; }
val() { [ $# -ge 2 ] && [ -n "$2" ] || die 12 "$1 needs a value."; }
ARGS=("$@")
while [ $# -gt 0 ]; do
    case "$1" in
        --case)         val "$@"; CASE="$2"; shift 2 ;;
        --investigator) val "$@"; INV="$2";  shift 2 ;;
        --mode)         val "$@"; MODE="$2"; shift 2 ;;
        --evidence)     val "$@"; EV="$2";   shift 2 ;;
        --unattended)   ASK=0; shift ;;
        --check-only)   ONLY=1; shift ;;
        *) die 12 "Unknown option: $1" ;;
    esac
done
case "$MODE" in ""|quick|full|memory|again|everything) ;; *) die 12 "Mode must be quick, full, memory, again or everything." ;; esac

head1 "  HAWK USB KIT - Linux"; say "  ${D}$(uname -n), $(date -u "+%Y-%m-%d %H:%M") UTC$N"
if [ "$(id -u)" != 0 ] && [ "$ONLY" = 0 ]; then
    command -v sudo >/dev/null 2>&1 || die 12 "Start this as root. Nothing was collected."
    say "  Administrator rights are needed. Enter your password if asked."
    exec sudo bash "$ROOT/start-linux.sh" ${ARGS[@]+"${ARGS[@]}"}
fi
command -v sha256sum >/dev/null 2>&1 || die 12 "sha256sum is missing on this machine, so the kit cannot be checked."

# On a screen: one line for each step instead of the whole log. The full text is saved beside the evidence folder.
show() {
    local l r buf="" n=0 all="?" name="" t=0 s c
    while :; do
        if IFS= read -r -t 1 l; then l="$buf$l"; buf=""
        else
            r=$?; buf="$buf$l"
            if [ "$r" -le 128 ]; then [ -z "$buf" ] || printf '%s\n' "$buf" >> "$OUT.log"; break; fi
            [ -z "$name" ] || printf '\r      %s%2s/%s%s  %-9s  %-46.46s %5ss' "$D" "$n" "$all" "$N" "running" "$name" "$((SECONDS - t))"
            continue
        fi
        printf '%s\n' "$l" >> "$OUT.log"
        case "$l" in
            *"] Steps: "*) all="${l##*Steps: }" ;;
            *"] Running collector "*)
                s="${l#*Running collector }"; c="${s%%:*}"; s="${s#*: }"; while IFS= read -r r; do case "$r" in "$c|"*) r="${r#*|*|}"; s="${r%%|*}"; break ;; esac; done < "$ROOT/Kit/Linux/Tools/collection_report.sh"
                [ "$s" = "$name" ] || { n=$((n + 1)); t=$SECONDS; }; name="$s"
                printf '\r      %s%2s/%s%s  %-9s  %-46.46s %5s ' "$D" "$n" "$all" "$N" "running" "$name" "" ;;
            *"]   Result of "*)
                s="${l##*: }"; case "$s" in Collected) c="$G" ;; Partly) c="$Y" ;; Failed) c="$R" ;; NotHere) c="$D"; s="not here" ;; *) c="" ;; esac
                printf '\r      %s%2s/%s%s  %s%-9s%s  %-46.46s %5ss\n' "$D" "$n" "$all" "$N" "$c" "$s" "$N" "$name" "$((SECONDS - t))"; name="" ;;
            *"[ERROR]   "*|*"[WARN ]   "*) ;;                # belongs to a step, its result says it
            *"[ERROR] "*) printf '\r      %s%s%s%-20s\n' "$R" "${l#*] }" "$N" "" ;;
            *"[WARN ] Missing on this computer"*) printf '\r      %s%s%s\n' "$Y" "${l#*] }" "$N" ;;
            *"] Running IOC extraction"*|*"] Generating HTML"*|*"] Building master"*|*"] Making the page"*) printf '      %s%s%s\n' "$D" "${l#*] }" "$N" ;;
        esac
    done
}

# Prints CHANGED/MISSING/ADDED lines. No output means that everything is as it was made.
check_kit() {
    [ -s "$ROOT/KIT-MANIFEST.sha256" ] || { say "    MISSING  KIT-MANIFEST.sha256"; return; }
    (cd "$ROOT" && LC_ALL=C sha256sum -c KIT-MANIFEST.sha256 2>/dev/null) | grep -v ': OK$' | sed 's/^/    CHANGED  /'
    (cd "$ROOT" && find . \( -path ./Evidence -o -path './System Volume Information' \) -prune -o ! -type d -print) \
        | sed 's|^\./||' | awk -v m="$ROOT/KIT-MANIFEST.sha256" '
            BEGIN { while ((getline l < m) > 0) { sub(/^[^ ]*  /, "", l); known[l] = 1 }
                    known["KIT-MANIFEST.sha256"] = known["HAWK-EVIDENCE.txt"] = 1 }
            !($0 in known) { print "    ADDED    " $0 }'
}
kit_id() { sha256sum < "$ROOT/KIT-MANIFEST.sha256" | cut -c1-64; }

head1 "[1/4] Checking the kit..."
BAD=$(check_kit)
if [ -n "$BAD" ]; then
    printf '%s\n' "$BAD" | head -20
    die 10 "This kit is not as it was made. Nothing was run. Use another kit and check this one on your own PC."
fi
ID=$(kit_id)
say "      $(grep -c . "$ROOT/KIT-MANIFEST.sha256") files are unchanged. Kit ID: $B$(printf '%s' "$ID" | cut -c1-16 | tr a-f A-F | sed 's/..../&-/g; s/-$//')$N"
say "      Compare the ID with the one on your label. If it differs, stop."
[ "$ONLY" = 1 ] && exit 0

head1 "[2/4] Looking for a place for the evidence..."
if [ -z "$EV" ]; then
    N=0
    while read -r _ m _; do
        m=$(printf '%b' "$m")                       # spaces are written as \040
        [ "$m" != / ] && [ -f "$m/HAWK-EVIDENCE.txt" ] || continue
        [ "$EV" = "$m/Evidence" ] || N=$((N + 1))
        EV="$m/Evidence"
    done < /proc/mounts
    [ "$N" -le 1 ] || die 11 "More than one evidence drive is connected. Keep one, or use --evidence."
    [ -n "$EV" ] || EV="$ROOT/Evidence"
fi
# Never on a disk of the machine itself: that could overwrite deleted files. Checked before
# anything is made there, on the nearest folder that exists.
case "$EV" in /*) ;; *) EV="$PWD/$EV" ;; esac
NEAR="$EV"; while [ ! -d "$NEAR" ]; do NEAR=$(dirname "$NEAR"); done
DEV=$(stat -c %d "$NEAR")
for d in / /boot /home /var /usr /etc /opt /srv /tmp /root; do
    [ -d "$d" ] && [ "$(stat -c %d "$d")" = "$DEV" ] && die 11 "$EV is on a disk of the machine you are examining. That can destroy deleted files. Connect an evidence drive."
done
mkdir -p "$EV" 2>/dev/null && [ -d "$EV" ] || die 11 "Cannot write to $EV. If the kit is write-protected (good), connect a second drive prepared as evidence drive."
EV=$(cd "$EV" && pwd -P)
( : > "$EV/.write-test" ) 2>/dev/null && rm -f "$EV/.write-test" || die 11 "Cannot write to $EV. If the kit is write-protected (good), connect a second drive prepared as evidence drive."
FREE=$(df -Pk "$EV" | awk 'NR == 2 { print int($4 / 1048576) }')
RAM=$(awk '/^MemTotal/ { print int($2 / 1048576) + 1 }' /proc/meminfo)
FS=$(stat -f -c %T "$EV")
say "      $EV ($FS, $FREE GB free)"
case "$EV" in "$ROOT"/*) say "      Tools and evidence share one drive. Two drives are safer: the tools can then stay write-protected." ;; esac

if [ "$ASK" = 1 ] && [ -z "$MODE" ]; then
    head1 "      What to collect"
    say "      ${B}1$N  Quick first look      running state, logs, autostart, accounts, most important files"
    say "      ${B}2$N  Full                  all items, without a copy of the memory"
    say "      ${B}3$N  Full with memory      best when malware may be running (slow)"
    say "      ${B}4$N  Missing items again   only what is missing in the last collection of this computer"
    say "      ${B}5$N  Everything            3, plus large places such as mail folders and downloads (very slow)"
    while [ -z "$MODE" ]; do
        read -r -p "      Choose 1, 2, 3, 4 or 5: " p || die 12 "No input."
        case "$p" in 1) MODE=quick ;; 2) MODE=full ;; 3) MODE=memory ;; 4) MODE=again ;; 5) MODE=everything ;; esac
    done
fi
OLD=""; NEEDMEM=0; { [ "$MODE" = memory ] || [ "$MODE" = everything ]; } && NEEDMEM=1
if [ "$MODE" = again ]; then
    . "$ROOT/Kit/Linux/Tools/collection_report.sh"
    # Newest first. The time stamp in the first lines of the list decides, not the date of the copy.
    NEW=""
    for t in "$EV"/*/COLLECTION_ITEMS_*.tsv; do
        [ -f "$t" ] || continue
        [ "$(awk -F '\t' '$1 == "#host" { print $2; exit }' "$t")" = "$(hostname 2>/dev/null || uname -n)" ] || continue
        b=$(awk -F '\t' '$1 == "#started" { print $2; exit }' "$t")
        if [ -z "$NEW" ] || [ "$(printf '%s\n%s\n' "$NEW" "$b" | LC_ALL=C sort | tail -n 1)" = "$b" ]; then NEW="$b"; OLD=$(dirname "$t"); LIST="$t"; fi
    done
    [ -n "$OLD" ] || die 12 "There is no earlier collection of this computer in $EV. Choose 1, 2 or 3 first."
    GAP=$(cr_gaps "$LIST" 0)
    [ -n "$GAP" ] || { say "      Nothing is missing in $OLD that can be collected again."; exit 0; }
    say "      $(printf '%s\n' "$GAP" | grep -c .) item(s) of $OLD are collected again."
    printf '%s\n' "$GAP" | grep -qx RAM && NEEDMEM=1
    CASE=$(awk -F '\t' '$1 == "#case" { print $2; exit }' "$LIST")
    [ "$ASK" = 1 ] || [ -n "$INV" ] || INV=$(awk -F '\t' '$1 == "#investigator" { print $2; exit }' "$LIST")
fi
if [ "$ASK" = 1 ]; then
    while [ -z "$CASE" ]; do read -r -p "      Case number: " CASE || die 12 "No input."; done
    while [ -z "$INV" ];  do read -r -p "      Your name: " INV || die 12 "No input."; done
    if [ -z "${DFIR_SECRETS_PASSWORD:-}" ]; then
        read -r -p "      Also copy files that hold passwords and keys, encrypted? Only with written permission (y/N): " p || p=""
        case "$p" in [yY]*)
            while :; do
                read -rs -p "      Password for that file, 12 characters or more: " P1 || die 12 "No input."; say ""
                read -rs -p "      The same password again: " P2 || die 12 "No input."; say ""
                [ "$P1" = "$P2" ] && [ "${#P1}" -ge 12 ] && break
            done
            DFIR_SECRETS_PASSWORD="$P1"; export DFIR_SECRETS_PASSWORD; unset P1 P2 ;;
        esac
    fi
fi
[ -n "$CASE" ] && [ -n "$INV" ] && [ -n "$MODE" ] || die 12 "Case, investigator and mode are needed."
if [ "$NEEDMEM" = 1 ]; then
    [ "$FS" = msdos ] && [ "$RAM" -ge 4 ] && die 11 "This drive is FAT32 and cannot hold files over 4 GB. Use an exFAT or NTFS evidence drive for the memory."
    [ "$FREE" -ge $((RAM + RAM / 10 + 2)) ] || die 11 "The memory needs about $((RAM + RAM / 10 + 2)) GB, only $FREE GB is free."
fi
[ "$(df -Pk "$EV" | awk 'NR == 2 { print $4 }')" -ge 204800 ] || die 11 "Less than 200 MB is free."

SAFE=$(printf '%s' "$CASE" | tr -c 'A-Za-z0-9_-' '_' | cut -c1-40)
OUT="$EV/${SAFE}_$(uname -n | tr -c 'A-Za-z0-9._\n-' '_')_$(date -u +%Y%m%dT%H%M%SZ)"
head1 "[3/4] Collecting ($MODE). Leave this window open..."
set -- --case "$CASE" --investigator "$INV" --output "$OUT"
[ "$MODE" = quick ] && set -- "$@" --profile triage
{ [ "$MODE" = memory ] || [ "$MODE" = everything ]; } && set -- "$@" --full-memory
[ "$MODE" = everything ] && set -- "$@" --profile everything
[ "$MODE" = again ] && set -- "$@" --recollect "$OLD"
if [ "$SCREEN" = 1 ]; then
    bash "$ROOT/Kit/Linux/collect.sh" "$@" 2>&1 </dev/null | show; CODE=${PIPESTATUS[0]}
else bash "$ROOT/Kit/Linux/collect.sh" "$@"; CODE=$?; fi
sync

head1 "[4/4] Checking the kit again..."
BAD=$(check_kit); SAME=true
{ [ -z "$BAD" ] && [ "$(kit_id)" = "$ID" ]; } || SAME=false
printf '{"Kit":"%s","UnchangedBefore":true,"UnchangedAfter":%s,"Mode":"%s","ExitCode":%s,"Finished":"%s"}\n' \
    "$ID" "$SAME" "$MODE" "$CODE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$OUT.kit.json"
sync
if [ "$SAME" = false ]; then
    printf '%s\n' "$BAD" | head -20
    die 13 "Something on this computer changed the kit while it ran. The evidence is in $OUT. Do not use this kit again: format it on a clean PC."
fi
say "      Unchanged."; say ""
if [ "$CODE" = 0 ]; then say "  ${G}DONE.$N"; else say "  ${Y}DONE$N, but some parts are missing (code $CODE). The collection report says which, why and what to do."; fi
say "  Evidence: $OUT"
say "  Read first: the file COLLECTION_REPORT_... in that folder. Then you can start the kit again with option 4."
[ -s "$OUT/OPEN-RESULT.html" ] && say "  See everything: OPEN-RESULT.html in that folder. Open it on your own PC."
say "  Next: unmount the drives. On your own PC, run Check-UsbKit.ps1 before you open anything."
exit "$CODE"
