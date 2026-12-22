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
                p.warn.map(|w| format!("{w:.1}")).unwrap_or_default(),
                p.crit.map(|c| format!("{c:.1}")).unwrap_or_default()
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
#[command(name = "check_synapse", version, about = "Nagios/Icinga check for Synapse Matrix homeserver")]
struct Args {
    #[arg(short = 'H', long)]
    host: String,

    #[arg(long, default_value = "http")]
    scheme: String,

    #[arg(long, default_value_t = 8008u16)]
    port: u16,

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

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let base_url = format!("{}://{}:{}", args.scheme, args.host, args.port);

    let client = match reqwest::Client::builder()
        .danger_accept_invalid_certs(args.no_verify_tls)
        .build()
    {
        Ok(c) => c,
        Err(e) => exit(Status::Unknown, format!("Failed to build HTTP client: {e}"), vec![]),
    };

    let start = Instant::now();

    let (health_res, federation_res, versions_res) = tokio::join!(
        client.get(format!("{base_url}/health")).send(),
        client.get(format!("{base_url}/_matrix/federation/v1/version")).send(),
        client.get(format!("{base_url}/_matrix/client/versions")).send(),
    );

    let elapsed_ms = start.elapsed().as_millis() as f64;

    let warn_ms = ms_threshold(args.warn_ms);
    let crit_ms = ms_threshold(args.crit_ms);
    let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

    let perf = vec![
        Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
    ];

    // Check /health endpoint - CRITICAL if fails
    let health_ok = match health_res {
        Ok(r) => {
            if r.status().is_success() {
                match r.text().await {
                    Ok(body) => body.trim() == "OK",
                    Err(_) => false,
                }
            } else {
                false
            }
        }
        Err(_) => false,
    };

    if !health_ok {
        let status = Status::Critical.max(resp_status);
        exit(status, "Synapse /health check FAILED".to_string(), perf);
    }

    // Check federation version - WARNING if fails
    let federation_version = match federation_res {
        Ok(r) => {
            if r.status().is_success() {
                match r.text().await {
                    Ok(txt) => {
                        let parsed: serde_json::Value = serde_json::from_str(&txt).unwrap_or(serde_json::Value::Null);
                        parsed["server"]["version"]
                            .as_str()
                            .unwrap_or("unknown")
                            .to_string()
                    }
                    Err(_) => {
                        let status = Status::Warning.max(resp_status);
                        exit(
                            status,
                            "Failed to parse federation version response".to_string(),
                            perf,
                        );
                    }
                }
            } else {
                let status = Status::Warning.max(resp_status);
                exit(
                    status,
                    format!("Federation version endpoint returned HTTP {}", r.status()),
                    perf,
                );
            }
        }
        Err(e) => {
            let status = Status::Warning.max(resp_status);
            exit(
                status,
                format!("Federation version request failed: {e}"),
                perf,
            );
        }
    };

    // Check client versions - WARNING if fails
    let client_versions_count = match versions_res {
        Ok(r) => {
            if r.status().is_success() {
                match r.text().await {
                    Ok(txt) => {
                        let parsed: serde_json::Value = serde_json::from_str(&txt).unwrap_or(serde_json::Value::Null);
                        parsed["versions"].as_array().map(|a| a.len()).unwrap_or(0)
                    }
                    Err(_) => {
                        let status = Status::Warning.max(resp_status);
                        exit(
                            status,
                            "Failed to parse client versions response".to_string(),
                            perf,
                        );
                    }
                }
            } else {
                let status = Status::Warning.max(resp_status);
                exit(
                    status,
                    format!("Client versions endpoint returned HTTP {}", r.status()),
                    perf,
                );
            }
        }
        Err(e) => {
            let status = Status::Warning.max(resp_status);
            exit(
                status,
                format!("Client versions request failed: {e}"),
                perf,
            );
        }
    };

    let final_status = resp_status;
    exit(
        final_status,
        format!(
            "Synapse OK - version {federation_version}, {client_versions_count} client versions supported, {elapsed_ms:.0}ms"
        ),
        perf,
    );
}
