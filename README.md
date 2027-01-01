# KRYPTRIX DevDoctor

**Know what's missing before debugging your application.**

DevDoctor is a lightweight, local developer-environment diagnostic tool. It
checks whether common tools can be found in PATH, reports duplicate or
invalid entries, optionally checks installed versions and selected loopback
ports, and produces shareable, intentionally redacted text, JSON or HTML
reports. It never installs anything or changes your configuration.

## Quick start

Python 3.10+ is the only runtime requirement. From a terminal in the cloned
repository:

```shell
git clone https://github.com/Chrinux-AI/KRYPTRIX-DevDoctor.git
cd KRYPTRIX-DevDoctor
python -m devdoctor --profile web --profile php
```

On Ubuntu, use `python3` if that is the installed command. On Windows, `py -3`
is another option. Optional local virtual environment installation:
`python -m pip install .`, then use `devdoctor`.

| Profile | Tools checked |
| --- | --- |
| base | Git, Python |
| web | Git, Node.js, npm |
| php | Git, PHP, Composer, MariaDB/MySQL client |
| android | Git, Java, ADB |
| containers | Git, Docker CLI |

```shell
python -m devdoctor --profile all --format json --output report.json
python -m devdoctor --profile php --check-ports --format html --output report.html
python -m devdoctor --profile web --versions
python -m devdoctor --profile base --strict
```

Open the HTML report in your browser. Reports refuse to overwrite existing
files. `--strict` exits 1 on missing tools or warnings, 0 otherwise; invalid
arguments or report write errors exit 2.

## Scope and safety

Default checks inspect PATH without executing discovered tools. Optional
`--versions` executes only fixed version arguments with a short timeout;
use it only when you trust the installed program files. Windows command
wrappers and Store aliases aren't executed. Numeric version strings are
extracted rather than displaying raw output. Multiple executable candidates
are reported without revealing their paths. Results do not read or export
environment values, system hostnames, user names, credentials, file contents,
database records or full executable paths; the PATH variable is read only
to locate executables. No telemetry or external network traffic is designed
into DevDoctor itself; a third-party executable runs in its normal environment
when version checks are explicitly enabled.

Optional ports are a small fixed set for the selected profile, restricted to
IPv4 loopback (127.0.0.1); an accepting socket is not proof of service identity,
proper authentication, or a healthy application. No remote scanning or
automatic fixes. A missing check is a finding, not a command to install.

## Development

```shell
python -m unittest discover -s tests -v
```

The CI configuration runs the suite on Ubuntu and Windows. This is an initial
v0.1.0 release, not a production certification or evidence of widespread
adoption. Contributions and reproducible issue reports are welcome.

## License

MIT. See [LICENSE](LICENSE).
