#!/bin/bash
# Показує справжній діалог pinentry-mac через обгортку на тимчасовому агенті
# й тимчасовому ключі. ~/.gnupg і YubiKey не задіяні. Пароль у діалозі: test
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=/opt/homebrew/bin
GNUPGHOME=$(mktemp -d /tmp/pcov.XXXXXX); export GNUPGHOME
trap '"$bin/gpgconf" --kill gpg-agent || true; rm -rf "$GNUPGHOME"' EXIT

configure() {
    printf 'pinentry-program %s\nenable-ssh-support\ndisable-scdaemon\npinentry-timeout 90\n' \
        "$1" > "$GNUPGHOME/gpg-agent.conf"
}

configure "$here/tests/fake-pinentry"
"$bin/gpgconf" --launch gpg-agent
SSH_AUTH_SOCK=$("$bin/gpgconf" --list-dirs agent-ssh-socket); export SSH_AUTH_SOCK
[[ $SSH_AUTH_SOCK == "$GNUPGHOME"/* ]] || { echo "Не той сокет: $SSH_AUTH_SOCK" >&2; exit 1; }

ssh-keygen -q -t ed25519 -N '' -C 'DEMO, password: test' -f "$GNUPGHOME/key"
ssh-add -q "$GNUPGHOME/key"
configure "${PINENTRY:-$here/pinentry-cov}"
"$bin/gpg-connect-agent" reloadagent /bye > /dev/null

echo demo > "$GNUPGHOME/msg"
echo "Зараз з'явиться діалог. Пароль: test"
if ssh-keygen -Y sign -f "$GNUPGHOME/key.pub" -n demo "$GNUPGHOME/msg"; then
    echo "OK: підпис створено"
else
    echo "Підпис не створено (скасовано, хибний пароль або тайм-аут)"; exit 1
fi
