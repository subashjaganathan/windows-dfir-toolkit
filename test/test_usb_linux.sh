#!/usr/bin/env bash
# The USB kit on Linux with made-up sticks: tools on a write-protected FAT stick that does not allow
# programs to run, evidence on a second one. Needs root, mkfs.vfat and loop devices.
#   sudo bash test/test_usb_linux.sh /path/to/kit/made/by/Make-UsbKit
set -u
K="${1:?give the folder of a finished kit}"
W=$(mktemp -d); fail=0
trap 'umount "$W/kit" "$W/ev" 2>/dev/null; rm -rf "$W"' EXIT
is() { if [ "$2" = "$3" ]; then echo "  [PASS] $1"; else echo "  [FAIL] $1: expected '$2', got '$3'"; fail=1; fi; }
mkdir "$W/kit" "$W/ev"
truncate -s 64M "$W/k.img"; truncate -s 1500M "$W/e.img"
mkfs.vfat -F 32 "$W/k.img" >/dev/null; mkfs.vfat -F 32 "$W/e.img" >/dev/null
mount -o loop,noexec "$W/k.img" "$W/kit"; cp -r "$K/." "$W/kit/"; umount "$W/kit"
mount -o loop,ro,noexec "$W/k.img" "$W/kit"; mount -o loop,noexec "$W/e.img" "$W/ev"; : > "$W/ev/HAWK-EVIDENCE.txt"
S="$W/kit/start-linux.sh"
# A small path list: with a large one the result depends on what this computer has.
printf 'T1\t1\tcopy\t-\t-\t/etc/hostname\tname\t-\n' > "$W/list.tsv"; export DFIR_PATH_LIST="$W/list.tsv"
bash "$S" --check-only > "$W/log" 2>&1; is "kit on the stick is fine" 0 $?
bash "$S" --unattended --case C --investigator t --mode quick --evidence "$W/disk/x" > "$W/log" 2>&1; is "evidence on the machine's disk is refused" 11 $?
is "... and nothing is made there" no "$([ -e "$W/disk" ] && echo yes || echo no)"
bash "$S" --unattended --case C --investigator t --mode memory > "$W/log" 2>&1; c=$?
[ "$(awk '/^MemTotal/ { print int($2 / 1048576) }' /proc/meminfo)" -lt 4 ] || is "memory copy on FAT32 is refused" 11 $c
bash "$S" --unattended --case '2026/01 x' --investigator t --mode quick > "$W/log" 2>&1; is "quick collection from the stick" 0 $?
is "evidence drive found by itself" 13 "$(cat "$W"/ev/Evidence/*/COLLECTION_MANIFEST_*.txt | grep -c '^COLLECTOR .*: OK')"
is "the Linux toolkit accepts its own files" 1 "$(cat "$W"/ev/Evidence/*/COLLECTION_MANIFEST_*.txt | grep -c 'TOOLKIT VERIFY: PASS')"
is "kit unchanged afterwards, on record" 1 "$(grep -c '"UnchangedAfter":true' "$W"/ev/Evidence/*.kit.json)"
bash "$S" --unattended --mode again > "$W/log" 2>&1; is "option 4, nothing missing: nothing is done" "0 1" "$? $(grep -c 'Nothing is missing' "$W/log")"
sed -i 's/^04	Collected	/04	Failed	/' "$W"/ev/Evidence/*/COLLECTION_ITEMS_*.tsv      # as if the users could not be read
bash "$S" --unattended --mode again > "$W/log" 2>&1; is "option 4 collects the missing item" "0 1" "$? $(grep -c '1 item(s) of' "$W/log")"
is "... and only that one" "2 1" "$(ls -d "$W"/ev/Evidence/*/ | wc -l | tr -d ' ') $(cat "$W"/ev/Evidence/*/COLLECTION_MANIFEST_*.txt | grep -c '^COLLECTOR 04: OK' | awk '{ print $1 - 1 }')"
cp -r "$K" "$W/c"; chmod -R u+w "$W/c"
# On a screen, from a stick without write protection: one line for each step, and nothing is left in the kit.
TERM=xterm script -qefc "bash '$W/c/start-linux.sh' --unattended --case S --investigator t --mode quick --evidence '$W/ev/Evidence'" /dev/null < /dev/null > "$W/log" 2>&1
is "a writable stick stays unchanged" "0 0" "$? $(grep -c 'ADDED\|CHANGED' "$W/log")"
is "the screen shows every step with its result" 13 "$(tr '\r' '\n' < "$W/log" | sed 's/\x1b\[[0-9;]*m//g' | grep -cE '^ +[0-9]+/13 +(Collected|Partly|not here) ')"
is "... and the full text is saved" 1 "$(grep -l 'Running collector 02' "$W"/ev/Evidence/S_*.log | wc -l | tr -d ' ')"
bad() { bash "$W/c/start-linux.sh" --unattended --case C --investigator t --mode quick --evidence "$W/ev/Evidence" > "$W/log" 2>&1; }
echo '#' >> "$W/c/Kit/Linux/collect.sh"; bad; is "changed file: nothing runs" "10 1" "$? $(grep -c 'CHANGED.*collect.sh' "$W/log")"
cp "$K/Kit/Linux/collect.sh" "$W/c/Kit/Linux/collect.sh"; : > "$W/c/.hidden file"; bad; is "added hidden file: nothing runs" "10 1" "$? $(grep -c 'ADDED.*\.hidden file' "$W/log")"
rm "$W/c/.hidden file"; ln -s /etc/passwd "$W/c/link"; bad; is "added link: nothing runs" 10 $?
rm "$W/c/link" "$W/c/Kit/Linux/hawk.sh"; bad; is "missing file: nothing runs" 10 $?
[ "$fail" = 0 ] && echo "USB kit on Linux: ALL PASS"; exit "$fail"
