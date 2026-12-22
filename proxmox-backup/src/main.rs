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
#[command(name = "check_proxmox_backup", version, about = "Nagios/Icinga check for Proxmox Backup Server")]
struct Args {
    #[arg(short = 'H', long)]
    host: String,

    #[arg(long, default_value_t = 8007u16)]
    port: u16,

    #[arg(long)]
    token_id: Option<String>,

    #[arg(long)]
    token_secret: Option<String>,

    #[arg(long)]
    username: Option<String>,

    #[arg(long)]
    password: Option<String>,

    #[arg(long)]
    no_verify_tls: bool,

    #[arg(long, default_value_t = 75.0)]
    warn_pct: f64,

    #[arg(long, default_value_t = 85.0)]
    crit_pct: f64,

    #[arg(long)]
    no_check_backups: bool,

    #[arg(long, default_value_t = 24u64)]
    backup_hours: u64,

    #[arg(long, default_value = "critical")]
    failed_state: String,

    #[arg(long, default_value_t = 2000.0)]
    warn_ms: f64,

    #[arg(long, default_value_t = 8000.0)]
    crit_ms: f64,
}

fn ms_threshold(v: f64) -> Option<f64> {
    if v == 0.0 { None } else { Some(v) }
}

fn format_gib(bytes: f64) -> String {
    format!("{:.1} GiB", bytes / 1024.0 / 1024.0 / 1024.0)
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let base_url = format!("https://{}:{}", args.host, args.port);

    let client = match reqwest::Client::builder()
        .danger_accept_invalid_certs(args.no_verify_tls)
        .build()
    {
        Ok(c) => c,
        Err(e) => exit(Status::Unknown, format!("Failed to build HTTP client: {e}"), vec![]),
    };

    // Determine auth
    let (auth_header, cookie_header) = if let (Some(id), Some(secret)) = (&args.token_id, &args.token_secret) {
        (Some(format!("PBSAPIToken={id}={secret}")), None)
    } else if let (Some(user), Some(pass)) = (&args.username, &args.password) {
        let ticket_url = format!("{base_url}/api2/json/access/ticket");
        let body = format!("username={}&password={}", urlencoding(user), urlencoding(pass));
        let resp = match client
            .post(&ticket_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => exit(Status::Critical, format!("Auth request failed: {e}"), vec![]),
        };
        if !resp.status().is_success() {
            exit(Status::Critical, format!("Auth failed with HTTP {}", resp.status()), vec![]);
        }
        let auth_text = match resp.text().await {
            Ok(t) => t,
            Err(e) => exit(Status::Critical, format!("Failed to read auth response: {e}"), vec![]),
        };
        let data: serde_json::Value = match serde_json::from_str(&auth_text) {
            Ok(v) => v,
            Err(e) => exit(Status::Critical, format!("Failed to parse auth response: {e}"), vec![]),
        };
        let ticket = match data["data"]["ticket"].as_str() {
            Some(t) => t.to_string(),
            None => exit(Status::Critical, "No ticket in auth response".to_string(), vec![]),
        };
        let csrf = data["data"]["CSRFPreventionToken"].as_str().unwrap_or("").to_string();
        (Some(format!("CSRFPreventionToken: {csrf}")), Some(format!("PBSAuthCookie={ticket}")))
    } else {
        exit(Status::Unknown, "Must provide --token-id/--token-secret or --username/--password".to_string(), vec![]);
    };

    let make_request = |url: String| {
        let mut req = client.get(&url);
        if let Some(ref auth) = auth_header {
            if auth.starts_with("PBSAPIToken=") {
                req = req.header("Authorization", auth.as_str());
            }
        }
        if let Some(ref cookie) = cookie_header {
            req = req.header("Cookie", cookie.as_str());
        }
        req
    };

    let start = Instant::now();

    // Get list of datastores
    let ds_resp = match make_request(format!("{base_url}/api2/json/admin/datastore"))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => exit(Status::Critical, format!("Failed to get datastores: {e}"), vec![]),
    };

    let elapsed_ms = start.elapsed().as_millis() as f64;

    if !ds_resp.status().is_success() {
        exit(
            Status::Critical,
            format!("Datastore list returned HTTP {}", ds_resp.status()),
            vec![],
        );
    }

    let ds_text = match ds_resp.text().await {
        Ok(t) => t,
        Err(e) => exit(Status::Critical, format!("Failed to read datastore list: {e}"), vec![]),
    };
    let ds_data: serde_json::Value = match serde_json::from_str(&ds_text) {
        Ok(v) => v,
        Err(e) => exit(Status::Critical, format!("Failed to parse datastore list: {e}"), vec![]),
    };

    let datastores = match ds_data["data"].as_array() {
        Some(a) => a.clone(),
        None => exit(Status::Critical, "No data array in datastore response".to_string(), vec![]),
    };

    let warn_ms = ms_threshold(args.warn_ms);
    let crit_ms = ms_threshold(args.crit_ms);
    let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

    let mut overall = resp_status;
    let mut perf: Vec<Perf> = Vec::new();
    let mut ds_summaries: Vec<String> = Vec::new();

    for ds in &datastores {
        let name = ds["store"].as_str().unwrap_or("unknown");
        let status_url = format!("{base_url}/api2/json/admin/datastore/{name}/status");
        let st_resp = match make_request(status_url).send().await {
            Ok(r) => r,
            Err(e) => {
                ds_summaries.push(format!("{name}: error ({e})"));
                continue;
            }
        };

        if !st_resp.status().is_success() {
            ds_summaries.push(format!("{name}: HTTP {}", st_resp.status()));
            continue;
        }

        let st_text = match st_resp.text().await {
            Ok(t) => t,
            Err(_) => {
                ds_summaries.push(format!("{name}: read error"));
                continue;
            }
        };
        let st_data: serde_json::Value = match serde_json::from_str(&st_text) {
            Ok(v) => v,
            Err(_) => {
                ds_summaries.push(format!("{name}: parse error"));
                continue;
            }
        };

        let total = st_data["data"]["total"].as_f64().unwrap_or(0.0);
        let used = st_data["data"]["used"].as_f64().unwrap_or(0.0);

        if total > 0.0 {
            let pct = used / total * 100.0;
            let ds_status = Status::from_thresholds(pct, Some(args.warn_pct), Some(args.crit_pct));
            overall = overall.max(ds_status);
            ds_summaries.push(format!(
                "{name} {:.1}% ({} of {})",
                pct,
                format_gib(used),
                format_gib(total)
            ));
            perf.push(
                Perf::new(&format!("{name}_usage"), pct, "%")
                    .warn(Some(args.warn_pct))
                    .crit(Some(args.crit_pct)),
            );
        } else {
            ds_summaries.push(format!("{name}: no capacity info"));
        }
    }

    // Check failed backups if enabled
    let mut failed_summary = String::new();
    let mut failed_count = 0u32;

    if !args.no_check_backups {
        let since = chrono::Utc::now().timestamp() as u64 - args.backup_hours * 3600;
        let tasks_url = format!(
            "{base_url}/api2/json/nodes/localhost/tasks?since={since}&typefilter=backup&errors=1&limit=1000"
        );
        if let Ok(tasks_resp) = make_request(tasks_url).send().await {
            if tasks_resp.status().is_success() {
                if let Ok(tasks_text) = tasks_resp.text().await {
                if let Ok(tasks_data) = serde_json::from_str::<serde_json::Value>(&tasks_text) {
                    if let Some(tasks) = tasks_data["data"].as_array() {
                        for task in tasks {
                            let upid = task["upid"].as_str().unwrap_or("");
                            let status_msg = task["status"].as_str().unwrap_or("");
                            // Extract store:vmid from UPID if possible
                            let desc = if !upid.is_empty() {
                                // UPID format: UPID:<node>:<pid>:<starttime>:<type>:<id>:<realm>:<user>
                                let parts: Vec<&str> = upid.split(':').collect();
                                if parts.len() >= 7 {
                                    format!("{}:{}", parts[5], parts[6].trim_end_matches(':'))
                                } else {
                                    upid.to_string()
                                }
                            } else {
                                "unknown".to_string()
                            };
                            if !status_msg.is_empty() && status_msg != "OK" {
                                failed_count += 1;
                                if !failed_summary.is_empty() {
                                    failed_summary.push_str("; ");
                                }
                                failed_summary.push_str(&format!("{desc} ({status_msg})"));
                            }
                        }
                    }
                }
                }
            }
        }

        if failed_count > 0 {
            let failed_status = if args.failed_state == "warning" { Status::Warning } else { Status::Critical };
            overall = overall.max(failed_status);
        }

        perf.push(Perf::new("failed_backups", failed_count as f64, "").warn(None).crit(None));
    }

    perf.push(Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms));

    let ds_msg = ds_summaries.join(", ");

    let msg = if failed_count > 0 {
        format!(
            "{failed_count} FAILED backup(s) in the last {}h: {failed_summary}; {ds_msg}",
            args.backup_hours
        )
    } else {
        ds_msg
    };

    exit(overall, msg, perf);
}

fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}
