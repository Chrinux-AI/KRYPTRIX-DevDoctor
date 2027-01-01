<p align="center"><img src="assets/devdoctor-mark.svg" width="100" alt="DevDoctor diagnostic mark"></p>

# KRYPTRIX DevDoctor

**Diagnose. Review. Verify.** Local developer environment intelligence.

DevDoctor helps developers diagnose tooling and runtime mismatches before
debugging an application. It checks PATH, duplicate or missing installations,
selected project manifests, runtime constraints and lockfile conflicts. A live
browser dashboard shows actual scan stages, findings, repair guidance and
whether a later scan verifies a fix. No automatic changes or installations.

## Quick start

Python 3.10+ is the only runtime requirement (Python 3.11+ for TOML project
analysis). Clone once, then launch the dashboard:

```powershell
git clone https://github.com/Chrinux-AI/KRYPTRIX-DevDoctor.git
cd KRYPTRIX-DevDoctor
py -3 -m devdoctor --profile all --dashboard
```

On Linux, use `python3` instead of `py -3`. Click **Start diagnostic** in
your browser. A real local scan runs and each check appears in the dashboard.
Use search, status filters, the scan activity panel and JSON export. After
manually applying a suggested fix, click **Verify fixes / re-scan**.
End the session with the browser button or Ctrl+C in the launch terminal.

### Local diagnostic history (v0.2.1)

Each completed dashboard scan automatically creates a uniquely dated JSON log
under `devdoctor-logs/` in the launch directory. The dashboard displays a
confirmed filename or a save error. Re-scans preserve earlier logs and
record observed fixes, UTC timestamps, actual check activity and the full
redacted report. These logs stay local; the default directory is gitignored.
Use `--log-dir PATH` to choose another folder, including for CLI scans.
The utility does not automatically delete or upload logs; if you choose a
custom folder inside a Git project, exclude that folder yourself.

To inspect a project and compare trusted installed runtime versions, specify
the project folder:

```powershell
py -3 -m devdoctor --project "C:\path\to\project" --versions --dashboard
```

The default never executes discovered tools. Use `--versions` only when
you trust your PATH installations. `--check-ports` optionally checks known
local TCP ports. For version mismatches the dashboard identifies the failing
constraint rather than just the presence of an executable.

| Profile | Tools checked |
| --- | --- |
| base | Git, Python |
| web | Git, Node.js, npm |
| php | Git, PHP, Composer, MariaDB/MySQL client |
| android | Git, Java, ADB |
| containers | Git, Docker CLI |

### Project-aware checks (v0.2.0)

- `package.json`: Node/npm engines, conflicting recognized lockfiles and
  declared package manager.
- `composer.json`: PHP constraints, extension declaration count, platform
  override warning and Composer lockfile presence.
- `composer.lock`: detects incompatibility between the selected PHP runtime
  and numeric locked package PHP requirements, including dev packages.
- `pyproject.toml`: compares the Python running DevDoctor to requires-python
  (on Python 3.11+; no extra TOML dependency on Python 3.10).

The constraint evaluator implements a conservative numeric subset of npm,
Composer and PEP 440 constraints (comparisons, supported caret/tilde ranges,
supported alternatives). Complex, wildcard and prerelease forms are reported
as unknown, not guessed. Manifest parsing is bounded to 1 MiB per file and
does not run scripts or install packages. Lockfile presence is not proof of
dependency integrity. This is not a dependency vulnerability scanner.

## Windows detection update (v0.2.2)

Git for Windows version strings such as `2.52.0.windows.1` are now recognized.
A missing tool means it was not discovered on PATH, not necessarily that it
is uninstalled. Review the existing installation before adding or reinstalling anything.

## CLI and reports

```shell
python -m devdoctor --profile all --format json --output report.json
python -m devdoctor --profile php --check-ports --format html --output report.html
python -m devdoctor --project . --versions
python -m devdoctor --profile base --strict
```

Reports refuse to overwrite existing files. `--strict` exits 1 on missing
tools, incompatible requirements or warnings, 0 otherwise. Unknown means
manual verification needed. Invalid arguments or report write errors exit 2.
Optional local virtual environment installation: `python -m pip install .`,
then use `devdoctor`.

## Scope and safety

Default checks inspect PATH without executing discovered tools. Optional
`--versions` executes fixed version arguments with a short timeout; use it
only when you trust the installed program files. Windows command wrappers
and Store aliases aren't executed. Numeric version strings are extracted
rather than displaying raw output. Duplicate executable candidates are
reported without revealing their paths. Reports redact full paths, environment
values, raw manifest text, credentials and raw command output. Project mode
reads only the selected known manifests/Composer lockfile and lockfile metadata,
not project scripts. No telemetry or external network traffic is designed into
DevDoctor; third-party executables run in their normal environment when explicitly
enabled.

The dashboard binds to a random port on IPv4 loopback only, with a unique
session capability, host/origin checks and a static content-security policy.
No arbitrary command execution, configuration changes or remote access.
Completed dashboard scans intentionally write local log files; CLI scans
write logs only with `--log-dir`.
The session URL is private; do not share it. Close the session when finished.
A rescan verifies changes in observed findings, not the cause of a repair.

Port checks are restricted to 127.0.0.1; an accepting socket is not proof of
service identity, proper authentication or a healthy application. No remote
scanning or automatic fixes. A missing check is a finding, not a command to install.

## Development

```shell
python -m unittest discover -s tests -v
```

The CI configuration runs the suite on Ubuntu and Windows. DevDoctor is
an early-stage open-source utility, not a production certification.
Contributions and reproducible issue reports are welcome.

## License

MIT. See [LICENSE](LICENSE).
