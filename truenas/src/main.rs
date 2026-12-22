// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) Florian Paul Azim Hoberg @gyptazy <gyptazy@gyptazy.com>

#![allow(deprecated)]

use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::Instant;
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::Message,
    Connector,
};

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
#[command(name = "check_truenas", version, about = "Nagios/Icinga check for TrueNAS")]
struct Args {
    #[arg(short = 'H', long)]
    host: String,

    #[arg(long, default_value = "wss")]
    scheme: String,

    #[arg(long, default_value_t = 0u16)]
    port: u16,

    #[arg(long)]
    api_key: Option<String>,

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

    #[arg(long, default_value_t = 45.0)]
    warn_temp: f64,

    #[arg(long, default_value_t = 55.0)]
    crit_temp: f64,

    #[arg(long, default_value_t = 2000.0)]
    warn_ms: f64,

    #[arg(long, default_value_t = 8000.0)]
    crit_ms: f64,
}

fn ms_threshold(v: f64) -> Option<f64> {
    if v == 0.0 { None } else { Some(v) }
}

// Skip-verify TLS verifier
#[derive(Debug)]
struct SkipCertVerify;

impl rustls::client::danger::ServerCertVerifier for SkipCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA1,
            rustls::SignatureScheme::ECDSA_SHA1_Legacy,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ED448,
        ]
    }
}

async fn ws_call(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    id: u64,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let msg = serde_json::json!({
        "id": id,
        "msg": "method",
        "method": method,
        "params": params
    });
    ws.send(Message::Text(msg.to_string().into()))
        .await
        .map_err(|e| format!("Send failed: {e}"))?;

    loop {
        match ws.next().await {
            Some(Ok(Message::Text(text))) => {
                let val: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| format!("Parse error: {e}"))?;
                if val["id"] == id {
                    if let Some(err) = val.get("error") {
                        return Err(format!("RPC error: {err}"));
                    }
                    return Ok(val["result"].clone());
                }
            }
            Some(Ok(Message::Ping(data))) => {
                ws.send(Message::Pong(data))
                    .await
                    .map_err(|e| format!("Pong failed: {e}"))?;
            }
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(format!("WS error: {e}")),
            None => return Err("Connection closed".to_string()),
        }
    }
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let valid_modes = ["alerts", "zpool", "zpool-capacity", "disk-temps", "update"];
    if !valid_modes.contains(&args.mode.as_str()) {
        exit(
            Status::Unknown,
            format!("Invalid mode '{}'; must be one of: {}", args.mode, valid_modes.join(", ")),
            vec![],
        );
    }

    let port = if args.port == 0 {
        if args.scheme == "wss" { 443 } else { 80 }
    } else {
        args.port
    };

    let url = format!("{}://{}:{}/api/current", args.scheme, args.host, port);

    let connector = if args.no_verify_tls {
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS config error")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipCertVerify))
        .with_no_client_auth();
        Some(Connector::Rustls(Arc::new(tls_config)))
    } else {
        let root_store = {
            let mut store = rustls::RootCertStore::empty();
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            store
        };
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS config error")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        Some(Connector::Rustls(Arc::new(tls_config)))
    };

    let start = Instant::now();

    let (mut ws, _) = match connect_async_tls_with_config(&url, None, false, connector).await {
        Ok(r) => r,
        Err(e) => exit(Status::Critical, format!("WebSocket connect failed: {e}"), vec![]),
    };

    // Authenticate
    let auth_result = if let Some(ref key) = args.api_key {
        ws_call(
            &mut ws,
            1,
            "auth.login_with_api_key",
            serde_json::json!([key]),
        )
        .await
    } else if let (Some(ref user), Some(ref pass)) = (&args.username, &args.password) {
        ws_call(
            &mut ws,
            1,
            "auth.login",
            serde_json::json!([user, pass]),
        )
        .await
    } else {
        exit(
            Status::Unknown,
            "Must provide --api-key or --username/--password".to_string(),
            vec![],
        );
    };

    match auth_result {
        Ok(v) => {
            if v != true {
                exit(Status::Critical, "Authentication failed".to_string(), vec![]);
            }
        }
        Err(e) => exit(Status::Critical, format!("Auth error: {e}"), vec![]),
    }

    let elapsed_ms = start.elapsed().as_millis() as f64;
    let warn_ms = ms_threshold(args.warn_ms);
    let crit_ms = ms_threshold(args.crit_ms);
    let resp_status = Status::from_thresholds(elapsed_ms, warn_ms, crit_ms);

    match args.mode.as_str() {
        "alerts" => {
            let result = match ws_call(&mut ws, 2, "alert.list", serde_json::json!([])).await {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("alert.list failed: {e}"), vec![]),
            };

            let alerts = match result.as_array() {
                Some(a) => a.clone(),
                None => exit(Status::Critical, "Unexpected alert.list response".to_string(), vec![]),
            };

            let mut crit_count = 0u32;
            let mut warn_count = 0u32;

            for alert in &alerts {
                if alert["dismissed"].as_bool().unwrap_or(false) {
                    continue;
                }
                let level = alert["level"].as_str().unwrap_or("");
                match level {
                    "CRITICAL" | "ALERT" => crit_count += 1,
                    "WARNING" | "NOTICE" => warn_count += 1,
                    _ => {}
                }
            }

            let overall = if crit_count > 0 {
                Status::Critical
            } else if warn_count > 0 {
                Status::Warning
            } else {
                Status::Ok
            }
            .max(resp_status);

            let perf = vec![
                Perf::new("critical_alerts", crit_count as f64, "").warn(None).crit(None),
                Perf::new("warning_alerts", warn_count as f64, "").warn(None).crit(None),
                Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
            ];

            exit(
                overall,
                format!("{crit_count} critical, {warn_count} warning alerts"),
                perf,
            );
        }

        "zpool" => {
            let result = match ws_call(&mut ws, 2, "pool.query", serde_json::json!([])).await {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("pool.query failed: {e}"), vec![]),
            };

            let pools = match result.as_array() {
                Some(a) => a.clone(),
                None => exit(Status::Critical, "Unexpected pool.query response".to_string(), vec![]),
            };

            let mut overall = resp_status;
            let mut messages: Vec<String> = Vec::new();
            let mut perf: Vec<Perf> = Vec::new();

            for pool in &pools {
                let name = pool["name"].as_str().unwrap_or("unknown");
                let status = pool["status"].as_str().unwrap_or("UNKNOWN");
                if status != "ONLINE" {
                    overall = overall.max(Status::Critical);
                    messages.push(format!("{name}: {status}"));
                } else {
                    messages.push(format!("{name}: ONLINE"));
                }
                let healthy = if status == "ONLINE" { 1.0 } else { 0.0 };
                perf.push(Perf::new(&format!("{name}_healthy"), healthy, "").warn(None).crit(None));
            }

            perf.push(Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms));

            exit(overall, messages.join(", "), perf);
        }

        "zpool-capacity" => {
            let result = match ws_call(
                &mut ws,
                2,
                "pool.dataset.query",
                serde_json::json!([
                    [["type", "=", "FILESYSTEM"]],
                    {"extra": {"flat": false}, "limit": 100}
                ]),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("pool.dataset.query failed: {e}"), vec![]),
            };

            let datasets = match result.as_array() {
                Some(a) => a.clone(),
                None => exit(Status::Critical, "Unexpected dataset query response".to_string(), vec![]),
            };

            let mut overall = resp_status;
            let mut perf: Vec<Perf> = Vec::new();
            let mut messages: Vec<String> = Vec::new();

            for ds in &datasets {
                let name = ds["name"].as_str().unwrap_or("");
                // Only root datasets (no slash in name)
                if name.contains('/') {
                    continue;
                }

                let used = ds["used"]["parsed"].as_f64().unwrap_or(0.0);
                let available = ds["available"]["parsed"].as_f64().unwrap_or(0.0);
                let total = used + available;

                if total > 0.0 {
                    let pct = used / total * 100.0;
                    let ds_status = Status::from_thresholds(pct, Some(args.warn_pct), Some(args.crit_pct));
                    overall = overall.max(ds_status);
                    messages.push(format!("{name}: {pct:.1}%"));
                    perf.push(
                        Perf::new(&format!("{name}_usage"), pct, "%")
                            .warn(Some(args.warn_pct))
                            .crit(Some(args.crit_pct)),
                    );
                }
            }

            perf.push(Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms));

            exit(overall, messages.join(", "), perf);
        }

        "disk-temps" => {
            let result = match ws_call(
                &mut ws,
                2,
                "disk.temperatures",
                serde_json::json!([null]),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("disk.temperatures failed: {e}"), vec![]),
            };

            let temps = match result.as_object() {
                Some(o) => o.clone(),
                None => exit(Status::Critical, "Unexpected disk.temperatures response".to_string(), vec![]),
            };

            let mut overall = resp_status;
            let mut perf: Vec<Perf> = Vec::new();
            let mut messages: Vec<String> = Vec::new();

            for (disk, temp_val) in &temps {
                let temp = temp_val.as_f64().unwrap_or(0.0);
                let disk_status = Status::from_thresholds(temp, Some(args.warn_temp), Some(args.crit_temp));
                overall = overall.max(disk_status);
                messages.push(format!("{disk}: {temp:.0}°C"));
                perf.push(
                    Perf::new(&format!("{disk}_temp"), temp, "")
                        .warn(Some(args.warn_temp))
                        .crit(Some(args.crit_temp)),
                );
            }

            perf.push(Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms));

            exit(overall, messages.join(", "), perf);
        }

        "update" => {
            let result = match ws_call(
                &mut ws,
                2,
                "update.check_available",
                serde_json::json!([]),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => exit(Status::Critical, format!("update.check_available failed: {e}"), vec![]),
            };

            let status_str = result["status"].as_str().unwrap_or("UNKNOWN");
            let overall = match status_str {
                "AVAILABLE" | "REBOOT_REQUIRED" => Status::Warning,
                _ => Status::Ok,
            }
            .max(resp_status);

            let perf = vec![
                Perf::new("response", elapsed_ms, "ms").warn(warn_ms).crit(crit_ms),
            ];

            exit(
                overall,
                format!("Update status: {status_str}"),
                perf,
            );
        }

        _ => unreachable!(),
    }
}
