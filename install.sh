#!/bin/bash
# ./install.sh              тести, встановлення, підключення до gpg-agent
# ./install.sh --uninstall  повертає pinentry-mac і видаляє встановлену копію
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${PINENTRY_COV_DIR:-$HOME/.local/libexec}
target=$dir/pinentry-cov
original=/opt/homebrew/bin/pinentry-mac
gpgconf=/opt/homebrew/bin/gpgconf
conf=${GNUPGHOME:-$HOME/.gnupg}/gpg-agent.conf

set_pinentry() {
    local tmp
    [[ -f $conf ]] || { echo "Немає $conf" >&2; exit 1; }
    tmp=$(mktemp "$conf.XXXXXX")
    chmod 600 "$tmp"
    PROGRAM=$1 awk '
        /^[ \t]*pinentry-program[ \t]/ { if (!done++) print "pinentry-program " ENVIRON["PROGRAM"]; next }
        { print }
        END { if (!done) print "pinentry-program " ENVIRON["PROGRAM"] }' "$conf" > "$tmp"
    mv -f "$tmp" "$conf"
    "$gpgconf" --check-options gpg-agent > /dev/null
    "$gpgconf" --reload gpg-agent
}

case ${1:-} in
    "")
        [[ -x $original ]] || { echo "Немає $original" >&2; exit 1; }
        /usr/bin/python3 "$here/tests/test_pinentry_cov.py"
        mkdir -p "$dir"
        tmp=$(mktemp "$target.XXXXXX")
        cp "$here/pinentry-cov" "$tmp"
        chmod 755 "$tmp"
        mv -f "$tmp" "$target"
        set_pinentry "$target"
        echo "Встановлено: $target" ;;
    --uninstall)
        set_pinentry "$original"
        rm -f "$target"
        echo "Повернуто $original" ;;
    *)
        echo "Використання: $0 [--uninstall]" >&2; exit 2 ;;
esac
