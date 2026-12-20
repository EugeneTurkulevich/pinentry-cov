#!/bin/bash
# ./build.sh && sudo ./install.sh   підключає модуль до sudo
# sudo ./install.sh --uninstall     прибирає рядок і модуль
#
# Після підключення скрипт чекає підтвердження, що sudo працює в іншій вкладці.
# Без нього (тайм-аут, Ctrl-C, закрите вікно) усе повертається до попереднього стану.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022

# PAM_COV_TEST_ROOT - лише для test_install.sh: під root він не діє.
root=
[[ $EUID -ne 0 ]] && root=${PAM_COV_TEST_ROOT:-}
[[ $EUID -eq 0 || -n $root ]] || { echo "Запустіть через sudo" >&2; exit 1; }

here=$(cd "$(dirname "$0")" && pwd)
built=$here/build/pam_cov.so
dir=$root/Library/Security/pam-cov
module=$dir/pam_cov.so
policy=$root/etc/pam.d/sudo_local
wait_seconds=${root:+3}; wait_seconds=${wait_seconds:-180}

fail() { echo "Помилка: $*" >&2; exit 1; }

# Модуль виконується як root, тож ніхто інший не повинен мати змоги його підмінити.
check_owner() {
    local path=$1 mode
    [[ ! -L $path ]] || fail "$path є символічним посиланням"
    [[ $(stat -f %u "$path") == "$EUID" ]] || fail "$path не належить root"
    mode=$(stat -f %Lp "$path")
    (( (8#$mode & 8#022) == 0 )) || fail "$path доступний для запису іншим"
}

# Замінює політику атомарно, зберігаючи власника й права.
write_policy() {
    local tmp
    tmp=$(mktemp "$root/etc/pam.d/.sudo_local.XXXXXX")
    cp -p "$policy" "$tmp"
    cat > "$tmp.new"
    chmod u+w "$tmp"
    cat "$tmp.new" > "$tmp"
    chmod "$(stat -f %Lp "$policy")" "$tmp"
    rm -f "$tmp.new"
    mv -f "$tmp" "$policy"
}

without_module() { awk -v m="pam_cov.so" 'index($0, m) == 0 || /^[ \t]*#/' "$policy"; }

[[ -f $policy && ! -L $policy ]] || fail "немає $policy"

case ${1:-} in
    --uninstall)
        without_module | write_policy
        rm -f "$module"
        rmdir "$dir" 2>/dev/null || true
        echo "Модуль відключено й видалено"
        exit 0 ;;
    "") ;;
    *) echo "Використання: sudo $0 [--uninstall]" >&2; exit 2 ;;
esac

[[ -f $built ]] || fail "спершу запустіть ./build.sh (без sudo)"
# bash 3.2 порівнює час до секунди, тому однаковий час вважаємо свіжою збіркою
[[ ! $here/pam_cov.c -nt $built ]] || fail "pam_cov.c новіший за збірку, запустіть ./build.sh"
lipo "$built" -verify_arch arm64e || fail "у збірці немає arm64e"
grep -Eq '^[ \t]*auth[ \t]+include[ \t]+sudo_local' "$root/etc/pam.d/sudo" ||
    fail "/etc/pam.d/sudo не підключає sudo_local"

mkdir -p "$dir"
for path in "$root/Library" "$root/Library/Security" "$dir"; do check_owner "$path"; done

saved=$(mktemp -d "$dir/.saved.XXXXXX")
cp -p "$policy" "$saved/policy"
[[ ! -f $module ]] || cp -p "$module" "$saved/module"
confirmed=
finish() {
    local status=$?
    trap '' INT TERM HUP
    trap - EXIT
    if [[ -z $confirmed ]]; then
        # Спершу політика: рядок без файлу модуля зламав би sudo.
        cp -p "$saved/policy" "$policy.rollback" && mv -f "$policy.rollback" "$policy"
        if [[ -f $saved/module ]]; then mv -f "$saved/module" "$module"; else rm -f "$module"; fi
        echo "Повернуто попередній стан" || true
        [[ $status -ne 0 ]] || status=1
    fi
    rm -rf "$saved"
    rmdir "$dir" 2>/dev/null || true
    exit "$status"
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

tmp=$(mktemp "$saved/new.XXXXXX")
cp "$built" "$tmp"
chmod 444 "$tmp"
mv -f "$tmp" "$module"
check_owner "$module"

# Перед першим правилом auth, щоб текст з'явився до запиту PIN.
without_module | awk -v line="auth       optional       ${module#"$root"}" '
    !done && /^[ \t]*auth[ \t]/ { print line; done = 1 }
    { print }
    END { if (!done) print line }' | write_policy

echo "Підключено $module"
grep -v '^#' "$policy"

# Для root sudo не питає PIN, але завантажує всі модулі політики.
if [[ -z $root ]]; then
    sudo -n true || fail "sudo не зміг завантажити політику з модулем"
fi

cat <<TEXT

НЕ закривайте це вікно. В ІНШІЙ вкладці виконайте:

    sudo -k true

Має з'явитися «Запустив / Тека / Команда», потім запит PIN, і команда має
завершитися без помилки. Через $wait_seconds с без відповіді зміни скасуються.
TEXT
input=/dev/tty; [[ -z $root ]] || input=/dev/stdin
answer=
printf 'Усе спрацювало? Введіть yes: '
read -r -t "$wait_seconds" answer < "$input" || true
echo
[[ $answer == yes ]] || fail "підтвердження не отримано"
confirmed=1
echo "Встановлено. Відключити: sudo $here/install.sh --uninstall"
