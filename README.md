# lumio-unitlint

**Static linter and hardening scorer for systemd unit files. Zero dependencies.**

Catches the mistakes systemd silently ignores (typos, directives in the wrong section, relative
`ExecStart` paths, deprecated settings, secrets in `Environment=`) and scores a service's
hardening from 0 to 100 with the exact directives to add. Runs anywhere Python does, on unit
files that are not installed, so it fits a pre-commit hook or CI job.

```sh
curl -LO https://github.com/lumiocraft/lumio-unitlint/releases/latest/download/lumio-unitlint.pyz && chmod +x lumio-unitlint.pyz
./lumio-unitlint.pyz /etc/systemd/system/myapp.service   # needs only Python 3.9+
```

![unitlint on a broken unit](docs/broken.png)

![unitlint demo](docs/demo.gif)

[![CI](https://github.com/lumiocraft/lumio-unitlint/actions/workflows/ci.yml/badge.svg)](https://github.com/lumiocraft/lumio-unitlint/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/lumiocraft/lumio-unitlint?color=d97706)](https://github.com/lumiocraft/lumio-unitlint/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![python: 3.9+](https://img.shields.io/badge/python-3.9%2B-d97706.svg)](https://www.python.org)

## Why unitlint

systemd ignores directives it does not recognise, so `RestartSecs=5` or a `StartLimitBurst` in
the wrong section does nothing and nobody tells you. `systemd-analyze security` (part of
[systemd](https://github.com/systemd/systemd), 17k+ stars) scores hardening but needs systemd
and a loaded unit. `systemd-analyze verify` checks syntax but not hardening. unitlint does both
statically.

| | systemd-analyze verify | systemd-analyze security | lumio-unitlint |
|---|---|---|---|
| Needs systemd installed | yes | yes, and a loaded unit | no (macOS, CI, containers) |
| Typo and wrong-section detection | partial | no | yes, with "did you mean" |
| Hardening score | no | yes (exposure level) | yes, 0-100 with grade |
| Tells you which directives to add | no | lists exposures | yes, biggest gain first |
| Secrets in `Environment=` | no | no | yes |
| CI gates | exit code | partial | `--min-score`, `--fail-on` |

The score is unitlint's own simple weighting of 23 directives (weights sum to 100), not the
numbers `systemd-analyze security` reports. Use both: this one in CI, that one on the host.

## Install

```sh
curl -LO https://github.com/lumiocraft/lumio-unitlint/releases/latest/download/lumio-unitlint.pyz
chmod +x lumio-unitlint.pyz
```

Verify the download against the checksums published with the release:

```sh
curl -LO https://github.com/lumiocraft/lumio-unitlint/releases/latest/download/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Or copy `unitlint.py`. It is the whole program.

## Usage

```sh
unitlint myapp.service
unitlint /etc/systemd/system            # every .service, .socket, .timer, .path under a directory
unitlint myapp.service --json
unitlint myapp.service --min-score 60   # CI: fail below a hardening score
unitlint *.service --fail-on warn       # CI: fail on warnings too (default: errors only)
cat myapp.service | unitlint -
```

![a fully hardened unit](docs/hardened.png)

Pre-commit hook:

```yaml
repos:
  - repo: local
    hooks:
      - id: unitlint
        name: unitlint
        entry: python3 unitlint.py --fail-on warn
        language: system
        files: '\.(service|socket|timer|path)$'
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` or a score below `--min-score`, `2`
unreadable input or an invalid argument (`--min-score` outside 0-100).

`--json` always prints a JSON list with one object per unit file, even for a single file.

## What it checks

- **Structure**: assignments outside a section, unknown sections, unknown directives with a
  close match, case errors (`execstart`), directives in the wrong section.
- **Services**: missing or relative `ExecStart`, shell syntax that systemd will not run, several
  `ExecStart` lines outside `oneshot`, `forking` without `PIDFile`, no `Restart=`, running as
  root, secrets in `Environment=`, invalid time spans, `oneshot` with `Restart=always`.
- **Dependencies**: `network.target` vs `network-online.target`, missing `[Install]`, bad
  `WantedBy`.
- **Deprecated**: cgroup v1 names (`MemoryLimit`, `CPUShares`, `BlockIO*`),
  `PermissionsStartOnly`, `StartLimitInterval`.
- **Hardening score** over `NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp`,
  `PrivateDevices`, `Protect*` kernel and cgroup options, `RestrictAddressFamilies`,
  `RestrictNamespaces`, `SystemCallFilter`, `CapabilityBoundingSet`, `MemoryDenyWriteExecute`,
  and more. `MemoryDenyWriteExecute` breaks JIT runtimes (Node, Java, .NET), so skip it for those.

The directive list covers systemd's documented `[Unit]`, `[Service]`, `[Install]`, `[Socket]`,
`[Timer]` and `[Path]` keys. Unrecognised keys with no close match are not reported, so a newer
systemd feature will not cause a false error.

## Development

```sh
python3 -m unittest discover -s tests   # 23 tests, no network and no systemd needed
python3 scripts/make_demo.py            # regenerate docs/*.txt captures
```

`scripts/make_demo.py` runs real unitlint on `examples/api.service` (a deliberately broken
unit) and `examples/hardened.service`. The screenshots and GIF are renders of those captures.

Contributions are welcome: open an issue first for anything bigger than a bug fix, keep the
tool dependency-free, and add a test with each change.

## License

MIT - see [LICENSE](LICENSE).
