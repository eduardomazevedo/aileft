# aileft

Tiny C tool printing 5h & weekly quota `% left`, `time left %`, and reset times for `claude`, `codex`, and `agy`.

## Install

**macOS / Linuxbrew:**
```sh
brew install eduardomazevedo/tap/aileft
```

To build from a checkout on macOS:

```sh
brew install openssl@3
make install
~/.local/bin/aileft
```

**Ubuntu (from source):**
```sh
sudo apt install build-essential libssl-dev   # once
make install                                  # installs to ~/.local/bin/aileft
```

Update: `git pull && make install` · Uninstall: `make uninstall`

## Credentials

The current source uses Claude Code credentials from the macOS Keychain or
`~/.claude/.credentials.json`, Codex's `auth.json` under `${CODEX_HOME:-~/.codex}`,
and the Antigravity token file or `agy usage --json`. Sign in through the
provider's CLI if your credentials expire. The C executable is the macOS entry
point. The legacy `aileft.sh` script requires Linux utilities and Bash 4+.
