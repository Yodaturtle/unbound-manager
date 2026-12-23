# Unbound DNS Manager

A web interface for [Unbound](https://nlnetlabs.nl/projects/unbound/) in home networks and small organisations. It works in one of two modes that can be switched at any time:

- **Own resolver:** a second container runs Unbound as a recursive resolver. Names are resolved directly at the responsible name servers, without a public DNS provider.
- **OPNsense:** the application manages the Unbound service of an existing OPNsense firewall through its API.

Records can be transferred when the mode changes.

## Features

- Zones, records (A, AAAA, MX, TXT), aliases and addresses, each with a view of its own
- One dialog for a name with IPv4 and IPv6 addresses, aliases, MX and TXT
- Templates for addresses, offered as suggestions while typing
- Replace an address everywhere, edit several records, import from hosts files and lists, export as CSV
- Forwarding (also DNS over TLS), access lists, blocklists with schedule, resolver options
- Query test, statistics, cache and logs
- Local accounts and login through OpenID Connect (Keycloak, Microsoft Entra ID or any other provider) with roles for reading, editing and administration
- English and German, light and dark mode
- Privacy report and adjustable retention periods

The [wiki](https://github.com/Yodaturtle/unbound-manager/wiki) explains installation and use with screenshots.

## Requirements

- Docker with the Compose plugin, on amd64 or arm64
- For the own resolver: port 53 (TCP and UDP) free on one address of the host, and outgoing DNS traffic to the internet
- For OPNsense: an API key of a user with the privileges that the application lists under *Settings → Connection*
- A reverse proxy with HTTPS for access from other devices

## Installation

The image `ghcr.io/yodaturtle/unbound-manager` is published for amd64 and arm64 and rebuilt every week with the current base packages.

1. Create a directory and download the example for your mode as `compose.yml`:

   ```sh
   mkdir unbound-manager && cd unbound-manager
   # own resolver, firewall optional
   curl -fsSL -o compose.yml https://raw.githubusercontent.com/Yodaturtle/unbound-manager/main/compose.resolver.example.yml
   # or: only a firewall
   curl -fsSL -o compose.yml https://raw.githubusercontent.com/Yodaturtle/unbound-manager/main/compose.opnsense.example.yml
   ```

2. Create the key that encrypts stored secrets. The container user (65532) has to be able to read it. Keep a copy; without it, stored API keys and client secrets are lost.

   ```sh
   openssl rand -hex 32 > encryption_key
   ```

3. Adjust `compose.yml`: the address for port 53, the time zone and `TRUSTED_PROXIES`.
4. Start:

   ```sh
   docker compose pull
   docker compose up -d
   ```

To build the image yourself, clone the repository, enable `build: .` in `compose.yml` and run `docker compose build` before the start.

## First steps

1. Open the application and create the administrator account. Until then, anyone who reaches the address can do this, so finish this step before you make the application available.
2. Under *Settings → Connection*, check and activate the own resolver or the firewall. Saving a connection does not activate it. If the firewall has an address in the internal network, tick *Allow internal address*.
3. If the firewall uses a certificate of its own, compare the shown fingerprint and confirm it. Certificate checks cannot be switched off.
4. Enter the address of the host as DNS server in your DHCP settings.

The own resolver answers only private networks at first. Other networks can be added as access lists. Do not make port 53 reachable from the internet.

## Configuration

Everything else is set in the interface. These variables belong to the environment:

| Variable | Default | Purpose |
| --- | --- | --- |
| `ENCRYPTION_KEY`, `ENCRYPTION_KEY_FILE` | created in the data directory | 64 hexadecimal characters |
| `TRUSTED_PROXIES` | empty | addresses or networks of reverse proxies, separated by commas |
| `RESOLVER_DIR` | empty | shared directory of both containers; enables the own resolver |
| `RESOLVER_HOST` | `resolver` | name or address of the resolver container |
| `RESOLVER_PORT` | `53` | port of the resolver inside the container |
| `OIDC_CLIENT_SECRET`, `OIDC_CLIENT_SECRET_FILE` | empty | replaces the client secret stored in the interface |
| `PUBLIC_URL` | empty | public address, required for OpenID Connect |
| `OPNSENSE_URL`, `OPNSENSE_API_KEY(_FILE)`, `OPNSENSE_API_SECRET(_FILE)` | empty | replace the values stored in the interface; an address set here may be internal |
| `AUTH_LOG_FILE` | empty | writes logins to a file that tools such as fail2ban can read |
| `LISTEN_ADDRESS` | `:8080` | address of the web server |
| `DATA_DIR` | `/data` | database and downloaded lists |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

Lines in `AUTH_LOG_FILE` look like this:

```text
2026-01-31T12:00:00Z auth_failed ip=192.0.2.20 user="name" reason=invalid_credentials
```

## Forgotten password

If nobody can sign in any more, this command sets a new random password for the emergency administrator and ends the sessions of the account. Another local account can be named at the end.

```sh
docker exec unbound-dns-manager unbound-dns-manager reset-password
```

## Update and backup

Back up the volume `data` and the file `encryption_key` first; stop the application for a consistent copy. Then:

```sh
docker compose pull
docker compose up -d
```

## Development

```sh
cd web && npm ci && npm run build && npm run check && npm test && cd ..
go test ./...
```

The integration tests need `unbound`, `unbound-checkconf` and the DNSSEC root key. The test against Keycloak runs if `TEST_KEYCLOAK_URL` names a disposable instance with the administrator `admin`/`admin`.

## Use of AI

This software, including its logo, was developed with the help of AI. It is tested automatically, but it has not been audited independently. Check it before you use it in a critical environment.

## Licence

Copyright (C) 2026 Nassi. Licensed under the [GNU General Public License, version 3 or later](LICENSE). Licences of included components are listed in [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).

This is an independent project. It is not affiliated with NLnet Labs or the OPNsense project.
