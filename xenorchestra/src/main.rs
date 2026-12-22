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
#[command(name = "check_xenorchestra", version, about = "Nagios/Icinga check for XenOrchestra")]
struct Args {
    #[arg(short = 'H', long)]
    host: String,

    #[arg(long, default_value_t = 443u16)]
    port: u16,

    #[arg(long)]
    token: Option<String>,

    #[arg(long)]
    username: Option<String>,

    #[arg(long)]
    password: Option<String>,

    #[arg(long)]
    no_verify_tls: bool,

    #[arg(long)]
    mode: String,

    #[arg(long, default_value_t = 80.0)]
    warn_pct: f64,

    #[arg(long, default_value_t = 90.0)]
    crit_pct: f64,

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

    if args.mode != "hosts" && args.mode != "sr" {
        exit(Status::Unknown, "Invalid mode; must be 'hosts' or 'sr'".to_string(), vec![]);
    }

    let base_url = format!("https://{}:{}", args.host, args.port);

    let client = match reqwest::Client::builder()
        .danger_accept_invalid_certs(args.no_verify_tls)
        .build()
    {
        Ok(c) => c,
        Err(e) => exit(Status::Unknown, format!("Failed to build HTTP client: {e}"), vec![]),
    };

    // Auth
    let auth_header: Option<String>;
    let cookie_header: Option<String>;

    if let Some(ref token) = args.token {
        auth_header = Some(format!("Bearer {token}"));
        cookie_header = None;
    } else if let (Some(ref user), Some(ref pass)) = (&args.username, &args.password) {
        let session_url = format!("{base_url}/rest/v0/session");
        let body = serde_json::json!({
            "email": user,
            "password": pass
        });
        let resp = match client
            .post(&session_url)
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => exit(Status::Critical, format!("Session request failed: {e}"), vec![]),
        };
        if !resp.status().is_success() {
            exit(Status::Critical, format!("Session auth failed with HTTP {}", resp.status()), vec![]);
        }
        // Collect set-cookie headers
        let cookies: Vec<String> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| {
                v.to_str()
                    .ok()
                    .and_then(|s| s.split(';').next())
                    .map(|s| s.trim().to_string())
            })
            .collect();
        auth_header = None;
        cookie_header = if cookies.is_empty() { None } else { Some(cookies.join("; ")) };
    } else {
        exit(Status::Unknown, "Must provide --token or --username/--password".to_string(), vec![]);
    }

    let make_request = |url: String| {
        let mut req = client.get(&url);
        if let Some(ref auth) = auth_header {
            req = req.header("Authorization", auth.as_str());
        }
        if let Some(ref cookie) = cookie_header {
            req = req.header("Cookie", cookie.as_str());
        }
        req
    };

    let start = Instant::now();

    let warn_ms = ms_threshold(args.warn_ms);
    let crit_ms = ms_threshold(args.crit_ms);

    match args.mode.as_str() {
        "hosts" => {
            let resp = match make_request(format!("{base_url}/rest/v0/hosts")).send().await {
                Ok(r) => r,
                Err(e) => exit(Status::Critical, format!("Failed to get hosts: {e}"), vec![]),
            };
            let elapsed_ms = start.elapsed().as_millis() as f64;
            let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

            if !resp.status().is_success() {
                exit(
                    Status::Critical.max(resp_status),
                    format!("Hosts endpoint returned HTTP {}", resp.status()),
                    vec![],
                );
            }

            let hosts_text = match resp.text().await {
                Ok(t) => t,
                Err(e) => exit(Status::Critical, format!("Failed to read hosts response: {e}"), vec![]),
            };
            let data: serde_json::Value = match serde_json::from_str(&hosts_text) {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("Failed to parse hosts response: {e}"), vec![]),
            };

            let hosts = match data.as_array() {
                Some(a) => a,
                None => exit(Status::Critical, "Unexpected hosts response format".to_string(), vec![]),
            };

            let total = hosts.len();
            let mut running = 0usize;
            let mut offline_names: Vec<String> = Vec::new();

            for host in hosts {
                let power = host["power_state"].as_str().unwrap_or("Unknown");
                let enabled = host["enabled"].as_bool().unwrap_or(false);
                let name = host["name_label"].as_str()
                    .or_else(|| host["hostname"].as_str())
                    .unwrap_or("unknown");
                if power == "Running" && enabled {
                    running += 1;
                } else {
                    offline_names.push(name.to_string());
                }
            }

            let perf = vec![
                Perf::new("hosts_online", running as f64, "").warn(None).crit(None),
                Perf::new("hosts_total", total as f64, "").warn(None).crit(None),
                Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
            ];

            if offline_names.is_empty() {
                exit(
                    resp_status,
                    format!("{running}/{total} hosts online, {elapsed_ms:.0}ms"),
                    perf,
                );
            } else {
                let final_status = Status::Critical.max(resp_status);
                exit(
                    final_status,
                    format!(
                        "{running}/{total} hosts online; OFFLINE: {}",
                        offline_names.join(", ")
                    ),
                    perf,
                );
            }
        }
        "sr" => {
            let resp = match make_request(format!("{base_url}/rest/v0/srs")).send().await {
                Ok(r) => r,
                Err(e) => exit(Status::Critical, format!("Failed to get SRs: {e}"), vec![]),
            };
            let elapsed_ms = start.elapsed().as_millis() as f64;
            let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

            if !resp.status().is_success() {
                exit(
                    Status::Critical.max(resp_status),
                    format!("SRs endpoint returned HTTP {}", resp.status()),
                    vec![],
                );
            }

            let srs_text = match resp.text().await {
                Ok(t) => t,
                Err(e) => exit(Status::Critical, format!("Failed to read SRs response: {e}"), vec![]),
            };
            let data: serde_json::Value = match serde_json::from_str(&srs_text) {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("Failed to parse SRs response: {e}"), vec![]),
            };

            let srs = match data.as_array() {
                Some(a) => a,
                None => exit(Status::Critical, "Unexpected SRs response format".to_string(), vec![]),
            };

            let mut overall = resp_status;
            let mut perf: Vec<Perf> = Vec::new();
            let mut messages: Vec<String> = Vec::new();
            let mut broken_names: Vec<String> = Vec::new();

            for sr in srs {
                let name = sr["name_label"].as_str().unwrap_or("unknown");
                let content_type = sr["content_type"].as_str().unwrap_or("");
                let sr_type = sr["type"].as_str().unwrap_or("");
                let broken = sr["broken"].as_bool().unwrap_or(false);

                if broken {
                    broken_names.push(name.to_string());
                    overall = overall.max(Status::Critical);
                    continue;
                }

                // Skip iso and udev from capacity checks
                if content_type == "iso" || sr_type == "udev" {
                    continue;
                }

                let physical_size = sr["physical_size"].as_f64().unwrap_or(0.0);
                let physical_utilisation = sr["physical_utilisation"].as_f64().unwrap_or(0.0);

                if physical_size > 0.0 {
                    let pct = physical_utilisation / physical_size * 100.0;
                    let sr_status = Status::from_thresholds(pct, Some(args.warn_pct), Some(args.crit_pct));
                    overall = overall.max(sr_status);
                    let safe_name = name.replace('\'', "_").replace(' ', "_");
                    perf.push(
                        Perf::new(&format!("{safe_name}_usage"), pct, "%")
                            .warn(Some(args.warn_pct))
                            .crit(Some(args.crit_pct)),
                    );
                    messages.push(format!("{name} {pct:.1}%"));
                }
            }

            perf.push(Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms));

            if !broken_names.is_empty() {
                messages.insert(0, format!("BROKEN SRs: {}", broken_names.join(", ")));
            }

            exit(overall, messages.join("; "), perf);
        }
        _ => unreachable!(),
    }
}
