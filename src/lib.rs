//! Caddy denylist sink for `laravel-rust-scanner-guard`: every banned IP and `ip_blocklist` entry in a Caddyfile snippet (`client_ip` matcher + `abort`).

use std::path::PathBuf;

use laravel::config::{Config, Env};
use laravel::container::Container;
use laravel::foundation::ServiceProvider;
use laravel_rust_scanner_guard::{
    DenylistEntry, DenylistSink, ScannerGuard, SinkFuture, comment, sync_file,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaddyConfig {
    /// `SCANNER_GUARD_CADDY_PATH`, default `storage/app/scanner-guard/denylist.caddy` (relative to
    /// the working directory). Include it from the server config.
    pub path: PathBuf,
    /// `SCANNER_GUARD_CADDY_RELOAD_COMMAND`, e.g. `caddy reload --config /etc/caddy/Caddyfile`. `None` = no reload.
    pub reload_command: Option<String>,
}

impl Default for CaddyConfig {
    fn default() -> Self {
        Self {
            path: "storage/app/scanner-guard/denylist.caddy".into(),
            reload_command: None,
        }
    }
}

/// A `@scanner_guard` `client_ip` matcher with one line per entry, and `abort @scanner_guard`.
#[must_use]
pub fn contents(entries: &[DenylistEntry]) -> String {
    // A matcher without a value is a Caddyfile error, so nothing banned = no matcher.
    if entries.is_empty() {
        return "# nothing banned\n".into();
    }
    let lines: Vec<String> = entries
        .iter()
        .map(|entry| format!("\tclient_ip {} {}", entry.ip, comment(entry)))
        .collect();
    format!(
        "@scanner_guard {{\n{}\n}}\nabort @scanner_guard\n",
        lines.join("\n")
    )
}

pub struct CaddySink {
    config: CaddyConfig,
}

impl CaddySink {
    #[must_use]
    pub fn new(config: CaddyConfig) -> Self {
        Self { config }
    }
}

impl DenylistSink for CaddySink {
    fn name(&self) -> &str {
        "caddy"
    }

    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a> {
        Box::pin(async move {
            sync_file(
                &self.config.path,
                &contents(entries),
                self.config.reload_command.as_deref(),
            )
        })
    }
}

/// Reads `SCANNER_GUARD_CADDY_*` and adds [`CaddySink`] to the registered `ScannerGuard`.
pub struct ScannerGuardCaddyServiceProvider;

impl ServiceProvider for ScannerGuardCaddyServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let filled = |name: &str| env.get::<String>(name).filter(|v| !v.trim().is_empty());
        config.set(CaddyConfig {
            path: filled("SCANNER_GUARD_CADDY_PATH")
                .map_or_else(|| CaddyConfig::default().path, PathBuf::from),
            reload_command: filled("SCANNER_GUARD_CADDY_RELOAD_COMMAND"),
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<CaddyConfig>().clone();
        app.resolve::<ScannerGuard>()
            .await?
            .add_sink(CaddySink::new(config));
        Ok(())
    }
}
