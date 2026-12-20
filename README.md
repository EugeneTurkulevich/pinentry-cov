# pinentry-cov

[Українська](README.uk.md)

A wrapper around `pinentry-mac` that shows **who is asking for your key**: the
command, what launched it, and its working directory. Useful when SSH or GPG
keys live on a YubiKey and a PIN dialog appears out of nowhere. Prototype, macOS
only.

The dialog gets extra lines like these (the labels are currently in Ukrainian):

    Запустив: bash (demo.sh) ← zsh (-c) ← claude ← zsh ← Warp   (launched by)
    Тека: /Users/me/project                                     (directory)
    PID: 62031, /usr/bin/ssh-keygen
    Команда: «ssh-keygen -Y sign -f key.pub -n demo msg»        (command)

## How it works

`gpg-agent` already tells pinentry the client PID (`OPTION owner=<pid>/<uid> <host>`),
but `pinentry-mac` does not display it. The wrapper resolves the process chain
from that PID and appends it to `SETDESC`.

    gpg-agent ── commands ──► filter ──► pinentry-mac
    gpg-agent ◄───────── PIN ─────────── pinentry-mac

The PIN never passes through the filter. If the context cannot be collected, the
dialog still appears, marked as coming from an unknown source.

## Requirements

- macOS with Command Line Tools (`/usr/bin/python3`)
- Homebrew on Apple Silicon (paths under `/opt/homebrew`): `brew install gnupg pinentry-mac`
- an existing `~/.gnupg/gpg-agent.conf`

No third-party Python packages are needed.

## Try it

    /usr/bin/python3 tests/test_pinentry_cov.py
    ./demo.sh        # real dialog, throwaway agent and key, password: test

The demo does not touch `~/.gnupg` or your YubiKey.

## Install

    ./install.sh              # run tests, copy, configure and reload gpg-agent
    ./install.sh --uninstall  # switch back to pinentry-mac and remove the copy

The agent runs the copy in `~/.local/libexec/pinentry-cov`, so edits in this
directory have no effect until you run the installer again. Only the
`pinentry-program` line in `gpg-agent.conf` is changed.

## SSH fails once after sudo

If the same YubiKey serves both `sudo` (PIV) and SSH through `gpg-agent` (OpenPGP),
the first SSH connection after `sudo` may fail with `Permission denied (publickey)`
and no PIN dialog, while the next one works. This happens with or without this
project: macOS resets the card after the sudo session, and `scdaemon` notices only
when its next command fails (`pcsc_transmit failed: reset card`).

Workaround: put this line at the top of `~/.ssh/config`, before the first `Host`:

    Match exec "/opt/homebrew/bin/gpg-connect-agent --no-autostart 'scd apdu 00CA004F00' 'scd serialno openpgp' /bye"

It runs before every SSH connection and takes the failure instead of the real
request. It only reads the applet ID and needs no PIN. Both commands are required:
in our tests either one alone did not help. If the file does not start with a
`Host` or `Match` line, add `Host *` after it, otherwise the options below would
depend on this command succeeding.

SSH will still ask for the PIN again after `sudo`, because the reset clears it.
Direct `gpg` calls are not covered. Tested with GnuPG 2.5.24 on macOS 27.3.

## Limitations

- The wrapper covers only requests that go through `gpg-agent` (SSH, GPG). For
  `sudo`, install the PAM module above.
- The dialog appears only when a PIN is needed, not for every signature. Enable
  the YubiKey touch policy if you want to confirm each use.
- Requests over `ForwardAgent` look like the local `ssh` process.
- This is a hint, not a security boundary. The executable path, process chain and
  PID come from the kernel, but the command line and the text in parentheses come
  from argv, which a process can change, and a program can be given any name.
- Command arguments are shown on screen, including any secrets in them.

## sudo

`sudo` with `pam_smartcard` asks for the PIN in the terminal and never uses
pinentry. `pam/` contains a PAM module that prints the same context before that
prompt. It only informs: it always returns `PAM_IGNORE`.

    Запустив: zsh (-g) ← Warp                  (launched by)
    Тека: ~/project                            (directory)
    Команда: «/usr/bin/sudo -k true»           (command)
    Enter PIN for '…':

    cd pam
    ./build.sh               # build and run the tests, no root needed
    ./test_install.sh        # test the installer on a temporary root
    sudo ./install.sh        # add the module to /etc/pam.d/sudo_local
    sudo ./install.sh --uninstall

The installer waits until you confirm that `sudo` works in another tab and
otherwise restores the previous state. If sudo ever breaks later, remove the
`pam_cov.so` line from `/etc/pam.d/sudo_local` from a root shell or recovery mode.

The context is shown only when sudo authenticates, not while its credential cache
is valid. The module ignores `PAM_SILENT`, which sudo sets by default, so scripts
calling `sudo -n` may print these lines too. Tested with sudo 1.9.17p2 on macOS 27.3.

## License

[MIT](LICENSE)
