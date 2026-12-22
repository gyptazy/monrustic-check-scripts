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
#[command(name = "check_proxmox_ve", version, about = "Nagios/Icinga check for Proxmox VE")]
struct Args {
    #[arg(short = 'H', long)]
    host: String,

    #[arg(long, default_value_t = 8006u16)]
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

    #[arg(long, default_value = "")]
    node: String,

    #[arg(long, default_value_t = 0u32)]
    expected_nodes: u32,

    #[arg(long, default_value = "critical")]
    offline_state: String,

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
        (Some(format!("PVEAPIToken={id}={secret}")), None)
    } else if let (Some(user), Some(pass)) = (&args.username, &args.password) {
        // POST to get ticket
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
        (Some(format!("CSRFPreventionToken: {csrf}")), Some(format!("PVEAuthCookie={ticket}")))
    } else {
        exit(Status::Unknown, "Must provide --token-id/--token-secret or --username/--password".to_string(), vec![]);
    };

    let make_request = |url: String| {
        let mut req = client.get(&url);
        if let Some(ref auth) = auth_header {
            // For token auth, use Authorization header; for csrf, it's already in auth_header string
            if auth.starts_with("PVEAPIToken=") {
                req = req.header("Authorization", auth.as_str());
            }
        }
        if let Some(ref cookie) = cookie_header {
            req = req.header("Cookie", cookie.as_str());
        }
        req
    };

    let start = Instant::now();

    let cluster_resp = match make_request(format!("{base_url}/api2/json/cluster/status"))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => exit(Status::Critical, format!("Failed to get cluster status: {e}"), vec![]),
    };

    let elapsed_ms = start.elapsed().as_millis() as f64;

    if !cluster_resp.status().is_success() {
        exit(
            Status::Critical,
            format!("Cluster status returned HTTP {}", cluster_resp.status()),
            vec![],
        );
    }

    let cluster_text = match cluster_resp.text().await {
        Ok(t) => t,
        Err(e) => exit(Status::Critical, format!("Failed to read cluster status: {e}"), vec![]),
    };
    let cluster_data: serde_json::Value = match serde_json::from_str(&cluster_text) {
        Ok(v) => v,
        Err(e) => exit(Status::Critical, format!("Failed to parse cluster status: {e}"), vec![]),
    };

    let items = match cluster_data["data"].as_array() {
        Some(a) => a,
        None => exit(Status::Critical, "No data array in cluster status".to_string(), vec![]),
    };

    // Find cluster info and nodes
    let mut cluster_name = String::from("unknown");
    let mut quorate = false;
    let mut nodes_online = 0u32;
    let mut nodes_total = 0u32;

    for item in items {
        let itype = item["type"].as_str().unwrap_or("");
        match itype {
            "cluster" => {
                cluster_name = item["name"].as_str().unwrap_or("unknown").to_string();
                quorate = item["quorate"].as_i64().unwrap_or(0) != 0;
            }
            "node" => {
                nodes_total += 1;
                if item["online"].as_i64().unwrap_or(0) != 0 {
                    nodes_online += 1;
                }
            }
            _ => {}
        }
    }

    // Get HA status for maintenance check
    let ha_resp = match make_request(format!("{base_url}/api2/json/cluster/ha/status/current"))
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => {
            // HA might not be configured; not fatal
            let warn_ms = ms_threshold(args.warn_ms);
            let crit_ms = ms_threshold(args.crit_ms);
            let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

            let nodes_offline = nodes_total - nodes_online;
            let mut overall = resp_status;

            if !quorate {
                overall = overall.max(Status::Critical);
            }

            if nodes_offline > 0 {
                let offline_status = if args.offline_state == "warning" { Status::Warning } else { Status::Critical };
                overall = overall.max(offline_status);
            }

            if args.expected_nodes > 0 && nodes_total != args.expected_nodes {
                overall = overall.max(Status::Critical);
            }

            let perf = vec![
                Perf::new("nodes_online", nodes_online as f64, "").warn(None).crit(None),
                Perf::new("nodes_total", nodes_total as f64, "").warn(None).crit(None),
                Perf::new("maintenance", 0.0, "").warn(None).crit(None),
                Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
            ];

            exit(
                overall,
                format!(
                    "cluster '{cluster_name}' quorate={quorate}, {nodes_online}/{nodes_total} nodes online, {elapsed_ms:.0}ms"
                ),
                perf,
            );
        }
    };

    let warn_ms = ms_threshold(args.warn_ms);
    let crit_ms = ms_threshold(args.crit_ms);
    let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

    let check_node = if args.node.is_empty() {
        // Find local node (online and local)
        items
            .iter()
            .find(|i| i["type"].as_str() == Some("node") && i["local"].as_i64().unwrap_or(0) != 0)
            .and_then(|i| i["name"].as_str())
            .unwrap_or("")
            .to_string()
    } else {
        args.node.clone()
    };

    let mut maintenance = false;

    if ha_resp.status().is_success() {
        let ha_text = ha_resp.text().await.unwrap_or_default();
        let ha_data: serde_json::Value = serde_json::from_str(&ha_text).unwrap_or(serde_json::Value::Null);
        if let Some(ha_items) = ha_data["data"].as_array() {
            for item in ha_items {
                if item["type"].as_str() == Some("node") {
                    let name = item["node"].as_str().unwrap_or("");
                    if check_node.is_empty() || name == check_node {
                        if item["state"].as_str() == Some("maintenance") {
                            maintenance = true;
                        }
                    }
                }
            }
        }
    }

    let nodes_offline = nodes_total - nodes_online;
    let mut overall = resp_status;

    if !quorate {
        overall = overall.max(Status::Critical);
    }

    if nodes_offline > 0 {
        let offline_status = if args.offline_state == "warning" { Status::Warning } else { Status::Critical };
        overall = overall.max(offline_status);
    }

    if args.expected_nodes > 0 && nodes_total != args.expected_nodes {
        overall = overall.max(Status::Critical);
    }

    if maintenance {
        overall = overall.max(Status::Warning);
    }

    let node_desc = if check_node.is_empty() { "local".to_string() } else { format!("'{check_node}'") };
    let maint_desc = if maintenance {
        format!("node {node_desc} IN maintenance")
    } else {
        format!("node {node_desc} not in maintenance")
    };

    let perf = vec![
        Perf::new("nodes_online", nodes_online as f64, "").warn(None).crit(None),
        Perf::new("nodes_total", nodes_total as f64, "").warn(None).crit(None),
        Perf::new("maintenance", if maintenance { 1.0 } else { 0.0 }, "").warn(None).crit(None),
        Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
    ];

    exit(
        overall,
        format!(
            "cluster '{cluster_name}' is {}, {nodes_online}/{nodes_total} nodes online, {maint_desc}, {elapsed_ms:.0} ms",
            if quorate { "quorate" } else { "NOT quorate" }
        ),
        perf,
    );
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
