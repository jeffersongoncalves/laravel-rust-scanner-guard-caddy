![Laravel Rust Scanner Guard Caddy](banners/laravel-rust-scanner-guard-caddy.png)



# Laravel Rust Scanner Guard Caddy

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-scanner-guard-caddy?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-caddy/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-scanner-guard-caddy/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-caddy/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-scanner-guard-caddy?style=flat-square)](LICENSE.md)



Caddy denylist sink for [laravel-rust-scanner-guard](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard). Writes every banned IP and `ip_blocklist` entry in a Caddyfile snippet (`client_ip` matcher + `abort`), so banned scanners are rejected by Caddy before they reach the app.



```caddyfile

@scanner_guard {

	client_ip 185.177.72.0/24 # static

	client_ip 203.0.113.7 # scanner_path, expires 2026-11-20T10:00:00Z

}

abort @scanner_guard

```



Rust port of [jeffersongoncalves/laravel-scanner-guard-caddy](https://github.com/jeffersongoncalves/laravel-scanner-guard-caddy). Same file, same lines, same env vars.



> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.



## Installation



```toml

[dependencies]

laravel-rust-scanner-guard = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard" }

laravel-rust-scanner-guard-caddy = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-caddy" }

```



```rust

Application::configure()

    .with_providers(|providers| {

        providers.add(laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider);

        providers.add(laravel_rust_scanner_guard::ScannerGuardServiceProvider);

        providers.add(laravel_rust_scanner_guard_caddy::ScannerGuardCaddyServiceProvider);

    })

```



`import` the file from your site block:



```caddyfile

example.com {

    import /var/www/app/storage/app/scanner-guard/denylist.caddy

    reverse_proxy localhost:8000

}

```



Running FrankenPHP in front of the app? It is Caddy: use this crate.



`scanner-guard:sync-denylist` now runs every minute, and right after every ban, unban and blocklist change.



## Configuration



| Env | Default | Meaning |

|---|---|---|

| `SCANNER_GUARD_CADDY_PATH` | `storage/app/scanner-guard/denylist.caddy` | Relative to the app's working directory |

| `SCANNER_GUARD_CADDY_RELOAD_COMMAND` | — | e.g. `caddy reload --config /etc/caddy/Caddyfile` |



The file is only rewritten when its content changes, through a temp file renamed over the target, so Caddy never reads a half-written list. Caddy only re-reads the file on reload: the command runs after a write, never otherwise. A non-zero exit is logged, never returned, and every sync runs it again until it succeeds (a `.reload` file next to the list marks it). The app's user must be allowed to run it without a password (sudoers).



### Behind a proxy or CDN



`client_ip` matches the client address Caddy resolved. Behind Cloudflare or a load balancer, set the global `servers { trusted_proxies ... }` (and `client_ip_headers CF-Connecting-IP` for Cloudflare), trusting only the proxy's ranges. Otherwise the denylist never matches a visitor.



## Testing



```bash

cargo test

```



## License



The MIT License (MIT). See [LICENSE](LICENSE.md).

