# GateShell v0.1.0

GateShell is a small Rust authorization gate that waits for a configured sequence of hidden command lines and then replaces itself with `/bin/zsh -l` using `exec`. It has no command parser, built-ins, pipes, or subprocess launch path before authorization.

## Requirements

- macOS with Rust/Cargo installed
- `/bin/zsh`

## Install and configure

From this directory:

```sh
chmod +x install.sh uninstall.sh
./install.sh
~/.local/bin/gateshell setup
```

Setup asks for 2–8 exact secret lines, recommends 3–5, and does not echo them. Each line is stored as an independent Argon2id password hash with a random salt. Use distinct, non-empty strings and do not reuse a login or account password. The config is created once at `~/.config/gateshell/config.json` with mode `0600`; its directory is `0700`. Setup refuses to overwrite an existing config. To change the sequence, first back up the config and remove it yourself, then run setup again.

Test in a separate terminal window first:

```sh
~/.local/bin/gateshell
```

Wrong input resets the sequence. Ctrl+C resets it, Ctrl+D exits while still locked, and Ctrl+Z cannot suspend the process while the hidden prompt is active. Ctrl+Z and Ctrl+\ are read as hidden input characters. An input/config error also exits without launching Zsh. Authorization attempts are recorded without secret text in `~/.local/share/gateshell/audit.log` when the directory is writable.

## Start it when Terminal opens (optional)

In Terminal settings, make a dedicated profile and set its startup command to the full path `~/.local/bin/gateshell` (expand `~` to your actual home path if Terminal does not). Keep your normal profile available as a recovery route. This only changes that Terminal profile; it does not set macOS's login shell.

Do not use `chsh` for this prototype. Configure and test the dedicated profile in another window before considering any broader startup change. If the profile fails, select your normal profile or open a new Terminal window.

## Uninstall / rollback

Run `./uninstall.sh` from this project or remove `~/.local/bin/gateshell`. The script preserves the config and audit log. Remove `~/.config/gateshell/config.json` only if you intentionally want to erase the stored hashes. No system shell configuration is changed, so rollback requires no `chsh` operation.

## Limits

GateShell is a convenience gate for sessions that are explicitly configured to start it. It is **not** an operating-system security boundary and cannot enforce “no exceptions” on a machine controlled by the same user. A user can start another program or shell through Terminal settings, another terminal app, SSH/remote commands, scripts, launchers, recovery mode, or by editing local files; an already authorized user can also change the configuration. It does not protect against administrators, malware, physical access, or a compromised account. Use macOS account controls, FileVault, and managed-device policy for actual access control.

Other limitations: Argon2id slows guessing but a weak sequence can still be guessed; terminal input and process memory are not guaranteed to be forensically erased; audit logging is best effort and may be modified by the account owner; terminal EOF exits rather than unlocking. The tests exercise the sequence state machine and config permissions, not system-wide bypass resistance.

## Build and tests

```sh
cargo test
cargo build --release
```

Tests need Rust dependencies available to Cargo. GateShell v0.1.0 is an experimental prototype, not a hardened login shell.
