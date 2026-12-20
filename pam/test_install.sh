#!/bin/bash
# Перевіряє install.sh на тимчасовому корені. Root не потрібен, система не змінюється.
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -ne 0 ]] || { echo "Не запускайте під root" >&2; exit 1; }
PAM_COV_TEST_ROOT=$(mktemp -d /private/tmp/pamcov.XXXXXX); export PAM_COV_TEST_ROOT
r=$PAM_COV_TEST_ROOT; trap 'chmod -R u+w "$r"; rm -rf "$r"' EXIT
mkdir -p "$r/etc/pam.d" "$r/Library/Security"; chmod 755 "$r/Library" "$r/Library/Security"
printf 'auth       include        sudo_local\n' > "$r/etc/pam.d/sudo"
printf '# comment\n#auth sufficient pam_tid.so\nauth       sufficient     pam_smartcard.so\n' > "$r/original"
p=$r/etc/pam.d/sudo_local; m=$r/Library/Security/pam-cov/pam_cov.so
cp "$r/original" "$p"; chmod 444 "$p"

die() { echo "FAIL: $*" >&2; exit 1; }
pristine() {
    cmp -s "$r/original" "$p" || die "$1: політика змінена"
    [[ ! -e $r/Library/Security/pam-cov ]] || die "$1: лишився модуль"
    [[ $(ls -A "$r/etc/pam.d" | tr '\n' ' ') == "sudo sudo_local " ]] || die "$1: сміття в pam.d"
    [[ $(stat -f %Lp "$p") == 444 ]] || die "$1: права"
}

# Скасування має сенс перевіряти лише після того, як модуль справді підключився.
reached() { grep -q 'Введіть yes' "$r/log" || { cat "$r/log" >&2; die "$1: не дійшло до підтвердження"; }; }
echo no | ./install.sh > "$r/log" 2>&1 && die "no прийнято"; reached "відмова"; pristine "відмова"
mkfifo "$r/in"; exec 9<> "$r/in"
./install.sh < "$r/in" > "$r/log" 2>&1 && die "тайм-аут прийнято"; reached "тайм-аут"; pristine "тайм-аут"
exec 9>&-; rm "$r/in"
for sig in INT TERM HUP; do
    mkfifo "$r/in"; exec 9<> "$r/in"
    python='import signal,os,sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execv(sys.argv[1], sys.argv[1:])'
    /usr/bin/python3 -c "$python" ./install.sh < "$r/in" > "$r/log" 2>&1 & pid=$!
    for _ in {1..50}; do grep -q 'Введіть yes' "$r/log" && break; sleep 0.1; done
    reached "$sig"; grep -q pam_cov.so "$p" || die "$sig: модуль не підключився"
    kill -"$sig" "$pid"; wait "$pid" && die "$sig: успіх"
    exec 9>&-; rm "$r/in"; pristine "$sig"
done

echo yes | ./install.sh > /dev/null || die "yes відхилено"
[[ $(grep -v '^#' "$p" | head -1) == "auth       optional       /Library/Security/pam-cov/pam_cov.so" ]] || die "порядок"
cmp -s build/pam_cov.so "$m" || die "модуль не той"
[[ $(ls -A "${m%/*}") == pam_cov.so ]] || die "лишилися тимчасові файли"
cp "$p" "$r/installed"
echo yes | ./install.sh > /dev/null; cmp -s "$r/installed" "$p" || die "повторне встановлення"
chmod u+w "$m"; echo old > "$m"
echo no | ./install.sh > "$r/log" 2>&1 && die "no прийнято"; reached "оновлення"
[[ $(cat "$m") == old ]] || die "стару версію модуля не повернуто"
cmp -s "$r/installed" "$p" || die "політику оновлення не повернуто"
./install.sh --uninstall > /dev/null; pristine "видалення"
chmod 777 "$r/Library/Security"
echo yes | ./install.sh > "$r/log" 2>&1 && die "небезпечну теку прийнято"
grep -q 'доступний для запису іншим' "$r/log" || die "небезпечна тека: інша помилка"
echo "install: OK"
