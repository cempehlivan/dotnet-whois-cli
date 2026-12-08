![icon](https://raw.githubusercontent.com/cempehlivan/dotnet-whois-cli/main/icon.jpg)
# DotNet Whois Lookup CLI Tool

A cross-platform `dotnet` tool that shows everything about a domain in one command:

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

Requires the [.NET 10 runtime](https://dotnet.microsoft.com/download/dotnet/10.0) or newer.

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

```
dotnet build
dotnet test
dotnet run --project DotnetWhoisCLI -- github.com
```

The unit tests do not touch the network (DNS, WHOIS and HTTP are replaced by fakes).

Releases: push a tag such as `v3.0.0`; the `Release` workflow tests, packs and publishes to NuGet (needs the `NUGET_API_KEY` repository secret) and creates a GitHub release.
