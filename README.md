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

## Limitations

- Covers only requests that go through `gpg-agent` (SSH, GPG). `sudo` with
  `pam_smartcard` does not use pinentry.
- The dialog appears only when a PIN is needed, not for every signature. Enable
  the YubiKey touch policy if you want to confirm each use.
- Requests over `ForwardAgent` look like the local `ssh` process.
- This is a hint, not a security boundary. The executable path, process chain and
  PID come from the kernel, but the command line and the text in parentheses come
  from argv, which a process can change, and a program can be given any name.
- Command arguments are shown on screen, including any secrets in them.

## License

[MIT](LICENSE)
