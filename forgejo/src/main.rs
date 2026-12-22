// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) Florian Paul Azim Hoberg @gyptazy <gyptazy@gyptazy.com>

use clap::Parser;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Status {
    Ok = 0,
    Warning = 1,
    Critical = 2,
    Unknown = 3,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::Warning => "WARNING",
            Status::Critical => "CRITICAL",
            Status::Unknown => "UNKNOWN",
        }
    }

    fn from_thresholds(value: f64, warn: Option<f64>, crit: Option<f64>) -> Self {
        if crit.is_some_and(|c| value >= c) {
            Status::Critical
        } else if warn.is_some_and(|w| value >= w) {
            Status::Warning
        } else {
            Status::Ok
        }
    }
}

struct Perf {
    label: String,
    value: f64,
    unit: String,
    warn: Option<f64>,
    crit: Option<f64>,
}

impl Perf {
    fn new(label: &str, value: f64, unit: &str) -> Self {
        Self {
            label: label.into(),
            value,
            unit: unit.into(),
            warn: None,
            crit: None,
        }
    }

    fn warn(mut self, w: Option<f64>) -> Self {
        self.warn = w;
        self
    }

    fn crit(mut self, c: Option<f64>) -> Self {
        self.crit = c;
        self
    }
}

fn exit(status: Status, msg: String, perf: Vec<Perf>) -> ! {
    let pd: String = perf
        .iter()
        .map(|p| {
            format!(
                "'{}'={:.3}{};{};{};0;",
                p.label,
                p.value,
                p.unit,
                p.warn
                    .map(|w| format!("{w:.1}"))
                    .unwrap_or_default(),
                p.crit
                    .map(|c| format!("{c:.1}"))
                    .unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join(" ");
    if pd.is_empty() {
        println!("{} - {}", status.as_str(), msg);
    } else {
        println!("{} - {} | {}", status.as_str(), msg, pd);
    }
    std::process::exit(status as i32);
}

#[derive(Parser, Debug)]
#[command(name = "check_forgejo", version, about = "Nagios/Icinga check for Forgejo")]
struct Args {
    #[arg(short = 'H', long)]
    host: String,

    #[arg(long, default_value = "https")]
    scheme: String,

    #[arg(long, default_value_t = 0u16)]
    port: u16,

    #[arg(long)]
    token: Option<String>,

    #[arg(long)]
    no_verify_tls: bool,

    #[arg(long, default_value_t = 2000.0)]
    warn_ms: f64,

    #[arg(long, default_value_t = 8000.0)]
    crit_ms: f64,
}

fn ms_threshold(v: f64) -> Option<f64> {
    if v == 0.0 { None } else { Some(v) }
}

fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    // Strip suffixes like "+gitea-1.22.0"
    let base = s.trim_start_matches('v').split('+').next()?;
    let parts: Vec<&str> = base.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let major = parts[0].parse().ok()?;
    let minor = parts[1].parse().ok()?;
    let patch = parts[2].parse().ok()?;
    Some((major, minor, patch))
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let base_port = if args.port == 0 {
        if args.scheme == "https" { 443 } else { 80 }
    } else {
        args.port
    };

    let base_url = format!("{}://{}:{}", args.scheme, args.host, base_port);

    let client = match reqwest::Client::builder()
        .danger_accept_invalid_certs(args.no_verify_tls)
        .build()
    {
        Ok(c) => c,
        Err(e) => exit(Status::Unknown, format!("Failed to build HTTP client: {e}"), vec![]),
    };

    let mut req = client.get(format!("{base_url}/api/v1/version"));
    if let Some(ref tok) = args.token {
        req = req.header("Authorization", format!("token {tok}"));
    }

    let start = Instant::now();
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => exit(Status::Critical, format!("Request failed: {e}"), vec![]),
    };
    let elapsed_ms = start.elapsed().as_millis() as f64;

    if !resp.status().is_success() {
        exit(
            Status::Critical,
            format!("HTTP {} from /api/v1/version", resp.status()),
            vec![],
        );
    }

    let version_text = match resp.text().await {
        Ok(t) => t,
        Err(e) => exit(Status::Critical, format!("Failed to read version response: {e}"), vec![]),
    };
    let body: serde_json::Value = match serde_json::from_str(&version_text) {
        Ok(v) => v,
        Err(e) => exit(Status::Critical, format!("Failed to parse version response: {e}"), vec![]),
    };

    let installed_str = match body["version"].as_str() {
        Some(s) => s.to_string(),
        None => exit(Status::Critical, "No 'version' field in response".to_string(), vec![]),
    };

    let installed = match parse_version(&installed_str) {
        Some(v) => v,
        None => exit(
            Status::Unknown,
            format!("Could not parse installed version: {installed_str}"),
            vec![],
        ),
    };

    // Fetch latest release from Forgejo's own instance
    let latest_resp = match client
        .get("https://code.forgejo.org/api/v1/repos/forgejo/forgejo/releases?limit=1&page=1&draft=false&pre-release=false")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => exit(
            Status::Unknown,
            format!("Failed to fetch latest release: {e}"),
            vec![],
        ),
    };

    let releases_text = match latest_resp.text().await {
        Ok(t) => t,
        Err(e) => exit(Status::Unknown, format!("Failed to read releases response: {e}"), vec![]),
    };
    let releases: serde_json::Value = match serde_json::from_str(&releases_text) {
        Ok(v) => v,
        Err(e) => exit(Status::Unknown, format!("Failed to parse releases response: {e}"), vec![]),
    };

    let latest_tag = match releases
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|r| r["tag_name"].as_str())
    {
        Some(t) => t.to_string(),
        None => exit(Status::Unknown, "Could not determine latest Forgejo release".to_string(), vec![]),
    };

    let latest = match parse_version(&latest_tag) {
        Some(v) => v,
        None => exit(
            Status::Unknown,
            format!("Could not parse latest version tag: {latest_tag}"),
            vec![],
        ),
    };

    let warn_ms = ms_threshold(args.warn_ms);
    let crit_ms = ms_threshold(args.crit_ms);
    let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

    let perf = vec![
        Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
    ];

    if installed >= latest {
        let status = resp_status;
        exit(
            status,
            format!(
                "Forgejo {installed_str} is up-to-date (latest: {latest_tag}) | response time {elapsed_ms:.0}ms"
            ),
            perf,
        );
    }

    let (imaj, imin, ipatch) = installed;
    let (lmaj, lmin, _lpatch) = latest;

    let ver_status = if imaj < lmaj || imin < lmin {
        Status::Critical
    } else if ipatch < _lpatch {
        Status::Warning
    } else {
        Status::Ok
    };

    let final_status = ver_status.max(resp_status);

    exit(
        final_status,
        format!(
            "Forgejo {installed_str} is outdated (latest: {latest_tag})"
        ),
        perf,
    );
}
