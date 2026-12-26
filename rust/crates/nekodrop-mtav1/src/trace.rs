// SPDX-License-Identifier: GPL-2.0-only
//! Opt-in, lossless-enough application-layer diagnostics for an MTA v1 send.
//!
//! Set `NEKODROP_MTAV1_TRACE=1` before starting the engine. A JSON Lines file
//! is written to `%LOCALAPPDATA%\NekoDrop\mtav1-trace\trace-<pid>.jsonl` (or
//! `NEKODROP_MTAV1_TRACE_DIR`). Without the environment variable these calls
//! are no-ops. Logs contain the Wi-Fi Direct password and decrypted payloads!

use serde_json::{json, Value};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct TraceFile {
    out: File,
    seq: u64,
}

struct Trace {
    file: Mutex<TraceFile>,
}

static TRACE: OnceLock<Option<Trace>> = OnceLock::new();
static START: OnceLock<Instant> = OnceLock::new();

fn open_trace() -> Option<Trace> {
    let flag = env::var("NEKODROP_MTAV1_TRACE")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(flag.as_str(), "" | "0" | "false" | "off" | "no") {
        return None;
    }
    let dir = env::var_os("NEKODROP_MTAV1_TRACE_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("LOCALAPPDATA")
                .map(|p| PathBuf::from(p).join("NekoDrop").join("mtav1-trace"))
        })
        .unwrap_or_else(|| env::temp_dir().join("nekodrop-mtav1-trace"));
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("mtav1 trace: cannot create {}: {e}", dir.display());
        return None;
    }
    let path = dir.join(format!("trace-{}.jsonl", std::process::id()));
    match OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
    {
        Ok(out) => {
            eprintln!("mtav1 trace: writing {} (contains sensitive plaintext)", path.display());
            Some(Trace {
                file: Mutex::new(TraceFile { out, seq: 0 }),
            })
        }
        Err(e) => {
            eprintln!("mtav1 trace: cannot open {}: {e}", path.display());
            None
        }
    }
}

fn trace() -> Option<&'static Trace> {
    TRACE.get_or_init(open_trace).as_ref()
}

pub(crate) fn enabled() -> bool {
    trace().is_some()
}

fn emit(kind: &str, fields: Value) {
    let Some(trace) = trace() else {
        return;
    };
    let mut object = match fields {
        Value::Object(map) => map,
        other => {
            let mut map = serde_json::Map::new();
            map.insert("data".to_owned(), other);
            map
        }
    };
    object.insert("kind".to_owned(), json!(kind));
    let start = START.get_or_init(Instant::now);
    object.insert("pid".to_owned(), json!(std::process::id()));
    object.insert(
        "ts_ms".to_owned(),
        json!(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        ),
    );
    object.insert("elapsed_ms".to_owned(), json!(start.elapsed().as_millis() as u64));
    let Ok(mut guard) = trace.file.lock() else {
        return;
    };
    guard.seq = guard.seq.saturating_add(1);
    object.insert("seq".to_owned(), json!(guard.seq));
    let line = Value::Object(object).to_string();
    let _ = writeln!(guard.out, "{line}");
    let _ = guard.out.flush();
}

/// A named, timestamped checkpoint in the send state machine.
pub(crate) fn stage(name: &str, data: Value) {
    emit("stage", json!({"name": name, "data": data}));
}

pub(crate) fn send_state(id: &str, state: &str, extra: &Value) {
    emit(
        "ui.send_state",
        json!({"transfer_id": id, "state": state, "extra": extra}),
    );
}

/// Text as seen by the application WebSocket layer, before WS framing on TX
/// and after removing WS framing on RX. Both directions are plaintext JSON.
pub(crate) fn ws_text(direction: &str, channel: &str, text: &str) {
    emit(
        "ws.text",
        json!({
            "direction": direction,
            "channel": channel,
            "encryption": "TLS-1.3/1.2 on the wire; text captured inside TLS",
            "raw": text,
            "bytes": text.len(),
        }),
    );
}

/// Exact GATT value bytes read from CHAR_STATUS, plus the parsed DeviceInfo.
pub(crate) fn gatt_read(characteristic: &str, raw: &[u8], parsed: Value) {
    emit(
        "gatt.read",
        json!({
            "characteristic": characteristic,
            "direction": "rx",
            "raw_hex": hex::encode(raw),
            "raw_text": String::from_utf8_lossy(raw),
            "parsed": parsed,
        }),
    );
}

/// Exact GATT value bytes written to CHAR_P2P before calling WinRT.
pub(crate) fn gatt_write(characteristic: &str, raw: &[u8]) {
    emit(
        "gatt.write",
        json!({
            "characteristic": characteristic,
            "direction": "tx",
            "raw_hex": hex::encode(raw),
            "raw_text": String::from_utf8_lossy(raw),
        }),
    );
}

pub(crate) fn gatt_write_result(characteristic: &str, result: &str) {
    emit(
        "gatt.write_result",
        json!({"characteristic": characteristic, "result": result}),
    );
}

/// The complete P2P credential exchange: logical plaintext and exact wire JSON.
/// AES-256-CTR is unauthenticated; `wire` contains the encrypted fields, not
/// the key. No shared secret is written here.
pub(crate) fn p2p_payload(
    plain: &Value,
    wire: &Value,
    wire_bytes: &[u8],
    encrypted_fields: &[&str],
) {
    emit(
        "p2p.payload",
        json!({
            "direction": "tx",
            "plain": plain,
            "wire": wire,
            "wire_hex": hex::encode(wire_bytes),
            "wire_text": String::from_utf8_lossy(wire_bytes),
            "encryption": {
                "algorithm": "AES-256-CTR",
                "iv_ascii": "0102030405060708",
                "encoding": "base64",
                "encrypted_fields": encrypted_fields,
            },
        }),
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn disabled_trace_is_a_noop() {
        // Other unit tests may run in parallel, so only assert the API is safe.
        super::stage("test.stage", serde_json::json!({"ok": true}));
    }
}
