// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) Florian Paul Azim Hoberg @gyptazy <gyptazy@gyptazy.com>

use clap::Parser;
use sha2::{Digest, Sha512};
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
#[command(name = "check_zsvirt", version, about = "Nagios/Icinga check for ZStack/ZSVirt")]
struct Args {
    #[arg(short = 'H', long)]
    host: String,

    #[arg(long, default_value = "http")]
    scheme: String,

    #[arg(long, default_value_t = 8080u16)]
    port: u16,

    #[arg(long, default_value = "admin")]
    username: String,

    #[arg(long)]
    password: Option<String>,

    #[arg(long)]
    no_verify_tls: bool,

    #[arg(long)]
    mode: String,

    #[arg(long, default_value_t = 0.0)]
    warn_mem_pct: f64,

    #[arg(long, default_value_t = 0.0)]
    crit_mem_pct: f64,

    #[arg(long, default_value_t = 120u64)]
    stale_warn_secs: u64,

    #[arg(long, default_value_t = 300u64)]
    stale_crit_secs: u64,

    #[arg(long, default_value_t = 2000.0)]
    warn_ms: f64,

    #[arg(long, default_value_t = 8000.0)]
    crit_ms: f64,
}

fn ms_threshold(v: f64) -> Option<f64> {
    if v == 0.0 { None } else { Some(v) }
}

fn sha512_hex(s: &str) -> String {
    let mut hasher = Sha512::new();
    hasher.update(s.as_bytes());
    let result = hasher.finalize();
    result.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_heartbeat(ts: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    // Try format: "Dec 23, 2026 2:58:36 AM" (single digit day, single digit hour)
    let trimmed = ts.trim();
    // Try with format "%b %e, %Y %l:%M:%S %p"
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(trimmed, "%b %e, %Y %l:%M:%S %p") {
        return Some(chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(naive, chrono::Utc));
    }
    // Try "%b %d, %Y %I:%M:%S %p"
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(trimmed, "%b %d, %Y %I:%M:%S %p") {
        return Some(chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(naive, chrono::Utc));
    }
    None
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let valid_modes = ["hosts", "vms", "management", "networks", "clusters"];
    if !valid_modes.contains(&args.mode.as_str()) {
        exit(
            Status::Unknown,
            format!(
                "Invalid mode '{}'; must be one of: {}",
                args.mode,
                valid_modes.join(", ")
            ),
            vec![],
        );
    }

    let base_url = format!("{}://{}:{}", args.scheme, args.host, args.port);

    let client = match reqwest::Client::builder()
        .danger_accept_invalid_certs(args.no_verify_tls)
        .build()
    {
        Ok(c) => c,
        Err(e) => exit(Status::Unknown, format!("Failed to build HTTP client: {e}"), vec![]),
    };

    // Login
    let password = match &args.password {
        Some(p) => p.clone(),
        None => exit(Status::Unknown, "Password is required".to_string(), vec![]),
    };

    let hashed_password = sha512_hex(&password);

    let login_body = serde_json::json!({
        "logInByAccount": {
            "accountName": args.username,
            "password": hashed_password
        }
    });

    let login_resp = match client
        .put(format!("{base_url}/zstack/v1/accounts/login"))
        .header("Content-Type", "application/json")
        .body(login_body.to_string())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => exit(Status::Critical, format!("Login request failed: {e}"), vec![]),
    };

    if !login_resp.status().is_success() {
        exit(
            Status::Critical,
            format!("Login failed with HTTP {}", login_resp.status()),
            vec![],
        );
    }

    let login_text = match login_resp.text().await {
        Ok(t) => t,
        Err(e) => exit(Status::Critical, format!("Failed to read login response: {e}"), vec![]),
    };
    let login_data: serde_json::Value = match serde_json::from_str(&login_text) {
        Ok(v) => v,
        Err(e) => exit(Status::Critical, format!("Failed to parse login response: {e}"), vec![]),
    };

    let session_uuid = match login_data["inventory"]["uuid"].as_str() {
        Some(u) => u.to_string(),
        None => exit(Status::Critical, "No session UUID in login response".to_string(), vec![]),
    };

    let make_request = |url: String| {
        client
            .get(&url)
            .header("Authorization", format!("OAuth {session_uuid}"))
    };

    let start = Instant::now();

    let warn_ms = ms_threshold(args.warn_ms);
    let crit_ms = ms_threshold(args.crit_ms);

    match args.mode.as_str() {
        "hosts" => {
            let resp = match make_request(format!("{base_url}/zstack/v1/hosts"))
                .send()
                .await
            {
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

            let resp_text = match resp.text().await {
                Ok(t) => t,
                Err(e) => exit(Status::Critical, format!("Failed to read hosts: {e}"), vec![]),
            };
            let data: serde_json::Value = match serde_json::from_str(&resp_text) {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("Failed to parse hosts: {e}"), vec![]),
            };

            let inventories = match data["inventories"].as_array() {
                Some(a) => a.clone(),
                None => exit(Status::Critical, "No inventories in hosts response".to_string(), vec![]),
            };

            let mut overall = resp_status;
            let mut perf: Vec<Perf> = Vec::new();
            let mut messages: Vec<String> = Vec::new();
            let mut total = 0usize;
            let mut connected = 0usize;
            let mut enabled = 0usize;

            for host in &inventories {
                total += 1;
                let name = host["name"].as_str().unwrap_or("unknown");
                let status = host["status"].as_str().unwrap_or("Disconnected");
                let state = host["state"].as_str().unwrap_or("Disabled");

                if status == "Connected" {
                    connected += 1;
                } else {
                    overall = overall.max(Status::Critical);
                    messages.push(format!("{name}: status={status}"));
                }

                if state == "Enabled" {
                    enabled += 1;
                } else {
                    overall = overall.max(Status::Warning);
                    if status == "Connected" {
                        messages.push(format!("{name}: state={state}"));
                    }
                }

                // Memory check
                let mem_pct_warn = if args.warn_mem_pct > 0.0 { Some(args.warn_mem_pct) } else { None };
                let mem_pct_crit = if args.crit_mem_pct > 0.0 { Some(args.crit_mem_pct) } else { None };

                if mem_pct_warn.is_some() || mem_pct_crit.is_some() {
                    let total_mem = host["totalMemoryCapacity"].as_f64().unwrap_or(0.0);
                    let avail_mem = host["availableMemoryCapacity"].as_f64().unwrap_or(0.0);
                    if total_mem > 0.0 {
                        let used_pct = (total_mem - avail_mem) / total_mem * 100.0;
                        let mem_status = Status::from_thresholds(used_pct, mem_pct_warn, mem_pct_crit);
                        overall = overall.max(mem_status);
                        let safe_name = name.replace(' ', "_");
                        perf.push(
                            Perf::new(&format!("{safe_name}_mem_pct"), used_pct, "%")
                                .warn(mem_pct_warn)
                                .crit(mem_pct_crit),
                        );
                    }
                }
            }

            perf.insert(0, Perf::new("hosts_connected", connected as f64, "").warn(None).crit(None));
            perf.insert(1, Perf::new("hosts_enabled", enabled as f64, "").warn(None).crit(None));
            perf.insert(2, Perf::new("hosts_total", total as f64, "").warn(None).crit(None));
            perf.push(Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms));

            let summary = if messages.is_empty() {
                format!("{connected}/{total} hosts Connected, {enabled}/{total} Enabled")
            } else {
                format!(
                    "{connected}/{total} hosts Connected, {enabled}/{total} Enabled; {}",
                    messages.join("; ")
                )
            };

            exit(overall, summary, perf);
        }

        "vms" => {
            let resp = match make_request(format!("{base_url}/zstack/v1/vm-instances"))
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => exit(Status::Critical, format!("Failed to get VMs: {e}"), vec![]),
            };
            let elapsed_ms = start.elapsed().as_millis() as f64;
            let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

            if !resp.status().is_success() {
                exit(
                    Status::Critical.max(resp_status),
                    format!("VM instances endpoint returned HTTP {}", resp.status()),
                    vec![],
                );
            }

            let resp_text = match resp.text().await {
                Ok(t) => t,
                Err(e) => exit(Status::Critical, format!("Failed to read VMs: {e}"), vec![]),
            };
            let data: serde_json::Value = match serde_json::from_str(&resp_text) {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("Failed to parse VMs: {e}"), vec![]),
            };

            let inventories = match data["inventories"].as_array() {
                Some(a) => a.clone(),
                None => exit(Status::Critical, "No inventories in VMs response".to_string(), vec![]),
            };

            let valid_states = ["Running", "Stopped", "Paused"];
            let mut overall = resp_status;
            let total = inventories.len();
            let mut ok_count = 0usize;
            let mut warn_vms: Vec<String> = Vec::new();

            for vm in &inventories {
                let name = vm["name"].as_str().unwrap_or("unknown");
                let state = vm["state"].as_str().unwrap_or("Unknown");
                if valid_states.contains(&state) {
                    ok_count += 1;
                } else {
                    overall = overall.max(Status::Warning);
                    warn_vms.push(format!("{name}:{state}"));
                }
            }

            let perf = vec![
                Perf::new("vms_ok", ok_count as f64, "").warn(None).crit(None),
                Perf::new("vms_total", total as f64, "").warn(None).crit(None),
                Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
            ];

            let msg = if warn_vms.is_empty() {
                format!("{ok_count}/{total} VMs in valid state")
            } else {
                format!(
                    "{ok_count}/{total} VMs OK; unexpected states: {}",
                    warn_vms.join(", ")
                )
            };

            exit(overall, msg, perf);
        }

        "management" => {
            let resp = match make_request(format!("{base_url}/zstack/v1/management-nodes"))
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => exit(Status::Critical, format!("Failed to get management nodes: {e}"), vec![]),
            };
            let elapsed_ms = start.elapsed().as_millis() as f64;
            let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

            if !resp.status().is_success() {
                exit(
                    Status::Critical.max(resp_status),
                    format!("Management nodes endpoint returned HTTP {}", resp.status()),
                    vec![],
                );
            }

            let resp_text = match resp.text().await {
                Ok(t) => t,
                Err(e) => exit(Status::Critical, format!("Failed to read management nodes: {e}"), vec![]),
            };
            let data: serde_json::Value = match serde_json::from_str(&resp_text) {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("Failed to parse management nodes: {e}"), vec![]),
            };

            let inventories = match data["inventories"].as_array() {
                Some(a) => a.clone(),
                None => exit(Status::Critical, "No inventories in management nodes response".to_string(), vec![]),
            };

            let now = chrono::Utc::now();
            let mut overall = resp_status;
            let mut messages: Vec<String> = Vec::new();
            let mut perf: Vec<Perf> = Vec::new();

            for node in &inventories {
                let name = node["hostName"].as_str()
                    .or_else(|| node["name"].as_str())
                    .unwrap_or("unknown");
                let heartbeat = node["heartBeat"].as_str().unwrap_or("");

                if heartbeat.is_empty() {
                    overall = overall.max(Status::Critical);
                    messages.push(format!("{name}: no heartbeat"));
                    continue;
                }

                match parse_heartbeat(heartbeat) {
                    Some(ts) => {
                        let age_secs = (now - ts).num_seconds().unsigned_abs();
                        let node_status = if age_secs >= args.stale_crit_secs {
                            Status::Critical
                        } else if age_secs >= args.stale_warn_secs {
                            Status::Warning
                        } else {
                            Status::Ok
                        };
                        overall = overall.max(node_status);
                        messages.push(format!("{name}: heartbeat {age_secs}s ago"));
                        let safe_name = name.replace('.', "_").replace(' ', "_");
                        perf.push(
                            Perf::new(&format!("{safe_name}_heartbeat_age"), age_secs as f64, "s")
                                .warn(Some(args.stale_warn_secs as f64))
                                .crit(Some(args.stale_crit_secs as f64)),
                        );
                    }
                    None => {
                        overall = overall.max(Status::Unknown);
                        messages.push(format!("{name}: cannot parse heartbeat '{heartbeat}'"));
                    }
                }
            }

            perf.push(Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms));

            exit(overall, messages.join("; "), perf);
        }

        "networks" => {
            let resp = match make_request(format!("{base_url}/zstack/v1/l3-networks"))
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => exit(Status::Critical, format!("Failed to get networks: {e}"), vec![]),
            };
            let elapsed_ms = start.elapsed().as_millis() as f64;
            let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

            if !resp.status().is_success() {
                exit(
                    Status::Critical.max(resp_status),
                    format!("Networks endpoint returned HTTP {}", resp.status()),
                    vec![],
                );
            }

            let resp_text = match resp.text().await {
                Ok(t) => t,
                Err(e) => exit(Status::Critical, format!("Failed to read networks: {e}"), vec![]),
            };
            let data: serde_json::Value = match serde_json::from_str(&resp_text) {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("Failed to parse networks: {e}"), vec![]),
            };

            let inventories = match data["inventories"].as_array() {
                Some(a) => a.clone(),
                None => exit(Status::Critical, "No inventories in networks response".to_string(), vec![]),
            };

            let total = inventories.len();
            let mut enabled_count = 0usize;
            let mut overall = resp_status;
            let mut disabled: Vec<String> = Vec::new();

            for net in &inventories {
                let name = net["name"].as_str().unwrap_or("unknown");
                let state = net["state"].as_str().unwrap_or("Disabled");
                if state == "Enabled" {
                    enabled_count += 1;
                } else {
                    overall = overall.max(Status::Warning);
                    disabled.push(name.to_string());
                }
            }

            let perf = vec![
                Perf::new("networks_enabled", enabled_count as f64, "").warn(None).crit(None),
                Perf::new("networks_total", total as f64, "").warn(None).crit(None),
                Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
            ];

            let msg = if disabled.is_empty() {
                format!("{enabled_count}/{total} networks Enabled")
            } else {
                format!(
                    "{enabled_count}/{total} networks Enabled; disabled: {}",
                    disabled.join(", ")
                )
            };

            exit(overall, msg, perf);
        }

        "clusters" => {
            let resp = match make_request(format!("{base_url}/zstack/v1/clusters"))
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => exit(Status::Critical, format!("Failed to get clusters: {e}"), vec![]),
            };
            let elapsed_ms = start.elapsed().as_millis() as f64;
            let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

            if !resp.status().is_success() {
                exit(
                    Status::Critical.max(resp_status),
                    format!("Clusters endpoint returned HTTP {}", resp.status()),
                    vec![],
                );
            }

            let resp_text = match resp.text().await {
                Ok(t) => t,
                Err(e) => exit(Status::Critical, format!("Failed to read clusters: {e}"), vec![]),
            };
            let data: serde_json::Value = match serde_json::from_str(&resp_text) {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("Failed to parse clusters: {e}"), vec![]),
            };

            let inventories = match data["inventories"].as_array() {
                Some(a) => a.clone(),
                None => exit(Status::Critical, "No inventories in clusters response".to_string(), vec![]),
            };

            let total = inventories.len();
            let mut enabled_count = 0usize;
            let mut overall = resp_status;
            let mut disabled: Vec<String> = Vec::new();

            for cluster in &inventories {
                let name = cluster["name"].as_str().unwrap_or("unknown");
                let state = cluster["state"].as_str().unwrap_or("Disabled");
                if state == "Enabled" {
                    enabled_count += 1;
                } else {
                    overall = overall.max(Status::Warning);
                    disabled.push(name.to_string());
                }
            }

            let perf = vec![
                Perf::new("clusters_enabled", enabled_count as f64, "").warn(None).crit(None),
                Perf::new("clusters_total", total as f64, "").warn(None).crit(None),
                Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
            ];

            let msg = if disabled.is_empty() {
                format!("{enabled_count}/{total} clusters Enabled")
            } else {
                format!(
                    "{enabled_count}/{total} clusters Enabled; disabled: {}",
                    disabled.join(", ")
                )
            };

            exit(overall, msg, perf);
        }

        _ => unreachable!(),
    }
}
