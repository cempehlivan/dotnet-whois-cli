![icon](https://raw.githubusercontent.com/cempehlivan/dotnet-whois-cli/main/icon.jpg)
# DotNet Whois Lookup CLI Tool

A cross-platform command-line tool that shows everything about a domain in one command:

- **Registration** via **RDAP** (with the registrar's RDAP for richer data), falling back to port-43 **WHOIS** for TLDs without RDAP (e.g. `.tr`). Thin registries such as `.com` are followed to the registrar's WHOIS server.
- **DNS records**: A, AAAA, CNAME, NS, SOA, MX, TXT, CAA, DS (UDP with automatic TCP fallback).
- **E-mail security**: MX, SPF (`-all`/`~all`/`+all`), DMARC policy, DKIM (common selectors), null MX.
- **IP / ASN**: reverse DNS, origin AS, network name, prefix and country (via Team Cymru).
- **SSL/TLS**: protocol, cipher suite, issuer, validity, key, SANs, chain — and whether the certificate is *actually* valid (expired / wrong host / untrusted chain are reported).
- **HTTP**: redirect chain, HTTP → HTTPS upgrade and security headers (HSTS, CSP, X-Frame-Options, ...).
- **Findings**: warnings for expiring domains/certificates, invalid certificates, missing SPF/DMARC/HSTS, ...
- Sub-domains and URLs are accepted (`https://mail.google.com/x` → registration of `google.com`), as are IDNs (`bücher.de`).
- `--json` output and meaningful exit codes for scripts and monitoring.

## Install

There are two ways to install it. The standalone binary needs nothing else on the machine.

### Option 1: Standalone binary (no .NET required)

Download the file for your platform from the [latest release](https://github.com/cempehlivan/dotnet-whois-cli/releases/latest):

| Platform | File |
| --- | --- |
| Windows (x64, also runs on ARM64 via emulation) | `whois-<version>-win-x64.zip` |
| Linux x64 | `whois-<version>-linux-x64.tar.gz` |
| Linux ARM64 | `whois-<version>-linux-arm64.tar.gz` |
| macOS Apple silicon | `whois-<version>-osx-arm64.tar.gz` |
| macOS Intel | `whois-<version>-osx-x64.tar.gz` |

Extract it and put `whois` / `whois.exe` in a folder that is on your `PATH`. `SHA256SUMS.txt` in the release lists the checksums.

Linux / macOS example:

``` bash
tar -xzf whois-*-linux-x64.tar.gz
sudo mv whois /usr/local/bin/whois
```

Windows (PowerShell) example:

``` powershell
Expand-Archive whois-*-win-x64.zip -DestinationPath "$env:LOCALAPPDATA\Programs\whois"
# then add that folder to your PATH
```

Notes:
- The binaries are compiled ahead-of-time (Native AOT): a single ~9 MB file that starts instantly.
- **Linux:** requires glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+, Fedora 36+, ...) and OpenSSL (`libssl`), which virtually every distribution ships. ICU is not needed.
- **macOS:** the binary is not signed. If macOS blocks it after downloading with a browser, run `xattr -d com.apple.quarantine ./whois`.
- **Windows:** SmartScreen may warn about an unknown publisher on first run; choose "More info → Run anyway".
- Many Linux/macOS systems already have a `whois` command in `/usr/bin`. `/usr/local/bin` normally comes first in `PATH`, so this tool takes precedence; the system one stays available as `/usr/bin/whois`.

### Option 2: .NET tool (requires the .NET SDK)

If you already have the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) or newer installed (the runtime alone is not enough, because `dotnet tool install` is an SDK command):

```
dotnet tool install -g DotnetWhoisCLI
```

Update an existing installation:

```
dotnet tool update -g DotnetWhoisCLI
```

On Linux/macOS you may need to add the dotnet tools folder to your `PATH`:

``` bash
export PATH=$PATH:$HOME/.dotnet/tools
```

> The command is called `whois`. On Linux/macOS it may conflict with the system `whois`; whichever comes first in `PATH` wins.

## Usage

```
whois github.com
whois https://www.example.com/some/page
whois github.com example.org bücher.de
whois -f domains.txt
cat domains.txt | whois -f -
```

![response](https://raw.githubusercontent.com/cempehlivan/dotnet-whois-cli/main/screenshot.jpg)

### Options

| Option | Description |
| --- | --- |
| `-f, --file <path>` | Read domains from a file, one per line (`#` starts a comment). `-` reads standard input. |
| `--json` | Print results as JSON (always an array). |
| `--raw` | Also query port-43 WHOIS and print the raw registry and registrar responses. |
| `--only <sections>` | Run only some sections: `whois`, `dns`, `mail`, `ip`, `ssl`, `http`. Comma separated or repeated. |
| `--dns-server <server>` | DNS resolver to use (`1.1.1.1`, `1.1.1.1:53`, `[2606:4700::1111]` or a host name). Defaults to the system resolver. |
| `--timeout <seconds>` | Timeout for each network operation (default `10`). |
| `--warn-days <days>` | Warn when the domain or certificate expires within this many days (default `30`). |
| `--version`, `-h, --help` | Version and help. |

Examples:

```
whois github.com --only ssl,http
whois example.com --raw --only whois
whois example.com --json | jq '.[0].registration.expires'
whois example.com --dns-server 1.1.1.1
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. Findings (warnings) do not change the exit code; inspect them with `--json`. |
| `1` | At least one requested section failed for at least one domain (network error, timeout, ...). |
| `2` | Invalid usage or input (unknown option, invalid domain, ...). |

### JSON

`--json` prints an array with one object per domain. Sections that were not requested or failed are omitted; failures are listed under `errors` and findings under `warnings`:

```json
[
  {
    "input": "github.com",
    "host": "github.com",
    "domain": "github.com",
    "registration": { "source": "rdap", "registrar": "MarkMonitor Inc.", "expires": "2028-10-09T18:20:50+00:00", "daysUntilExpiry": 670, "...": "..." },
    "dns": { "resolver": "1.1.1.1:53", "records": [ { "name": "github.com", "type": "A", "ttl": 60, "value": "140.82.121.4" } ] },
    "mail": { "spf": "v=spf1 ... ~all", "spfAll": "~all", "dmarcPolicy": "quarantine", "...": "..." },
    "ssl": { "valid": true, "daysUntilExpiry": 50, "...": "..." },
    "warnings": [],
    "errors": {}
  }
]
```

### Cache

The IANA RDAP bootstrap file, the [Public Suffix List](https://publicsuffix.org) and the WHOIS server of each TLD are cached in
`%LOCALAPPDATA%\DotnetWhoisCLI\cache` (Windows) or `~/.local/share/DotnetWhoisCLI/cache` (Linux/macOS). Set `DOTNET_WHOIS_CACHE_DIR` to use another folder.
If a refresh fails, the last cached copy is used.

## Development

Requires the .NET 10 SDK.

```
dotnet build
dotnet test
dotnet run --project DotnetWhoisCLI -- github.com
```

The unit tests do not touch the network (DNS, WHOIS and HTTP are replaced by fakes).

Build a standalone Native AOT binary for the current platform (on Windows this needs Visual Studio with the "Desktop development with C++" workload; on Linux `clang` and `zlib1g-dev`; on macOS Xcode command line tools):

```
dotnet publish DotnetWhoisCLI -c Release -r win-x64 -p:PublishAot=true -o publish
```

Use `linux-x64`, `linux-arm64`, `osx-arm64` or `osx-x64` for other platforms (Native AOT cannot cross-compile between operating systems). The project has the AOT/trim analyzers enabled, and CI fails on any trim/AOT warning.

### Releasing

Push a tag such as `v3.1.0`. The `Release` workflow then:

1. runs the tests,
2. builds the Native AOT binaries for all platforms above and smoke-tests them,
3. packs the dotnet tool and publishes it to NuGet with [Trusted Publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing) (no API key is stored in GitHub),
4. creates a GitHub release with the binaries, the `.nupkg` and `SHA256SUMS.txt` attached.

The version comes from the tag, so `Version` in the `.csproj` only matters for local builds.

One-time setup for NuGet Trusted Publishing:

1. On nuget.org, open your account → **Trusted Publishing** and add a GitHub Actions policy with owner `cempehlivan`, repository `dotnet-whois-cli` and workflow file `release.yml`.
2. In the GitHub repository settings, add the secret `NUGET_USER` containing your nuget.org profile name (not your e-mail).
