//! Jalur panas ingest untuk AI Sentinel.
//!
//! Python tetap memegang aturan, model, dan API; modul ini hanya melakukan
//! pekerjaan yang murni mekanis dan mahal di Python: memecah baris log menjadi
//! field terstruktur dan menghitung entropi payload. Semantiknya sengaja dibuat
//! identik dengan `sentinel/ingest.py`, dan `tests/test_rust_parity.py` menjaga
//! kedua implementasi tetap sama.

use pyo3::prelude::*;
use pyo3::types::PyDict;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

fn combined() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>[^"]*?) HTTP/[\d.]+" (?P<status>\d{3}) (?P<bytes>\S+)(?: "[^"]*" "(?P<ua>[^"]*)")?"#,
        )
        .expect("regex combined valid")
    })
}

fn auth_fail() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: (?:Failed|Invalid user) (?:\w+ )?(?:for )?(?P<user>\S+) from (?P<ip>[\d.]+)",
        )
        .expect("regex auth valid")
    })
}

fn sudo_line() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}) \S+ sudo:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$",
        )
        .expect("regex sudo valid")
    })
}

fn set<'py, V>(dict: &Bound<'py, PyDict>, key: &str, value: V) -> PyResult<()>
where
    V: pyo3::ToPyObject,
{
    dict.set_item(key, value)
}

/// `[\d.]+` di Python: minimal satu karakter, hanya digit atau titik.
fn is_plain_ip(token: &str) -> bool {
    !token.is_empty() && token.chars().all(|c| c.is_ascii_digit() || c == '.')
}

#[pyfunction]
#[pyo3(signature = (text, source = "log"))]
fn parse_lines(py: Python<'_>, text: &str, source: &str) -> PyResult<(Vec<PyObject>, usize)> {
    let mut events: Vec<PyObject> = Vec::new();
    let mut skipped = 0usize;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }

        let dict = PyDict::new_bound(py);

        if line.starts_with('{') {
            set(&dict, "kind", "json")?;
            set(&dict, "raw", line)?;
            events.push(dict.into());
            continue;
        }

        if let Some(caps) = combined().captures(line) {
            let raw_bytes = caps.name("bytes").map(|m| m.as_str()).unwrap_or("");
            set(&dict, "kind", "http")?;
            set(&dict, "ip", caps.name("ip").unwrap().as_str())?;
            set(&dict, "ts", caps.name("ts").unwrap().as_str())?;
            set(&dict, "method", caps.name("method").unwrap().as_str())?;
            set(&dict, "path", caps.name("path").unwrap().as_str())?;
            set(
                &dict,
                "status",
                caps.name("status").unwrap().as_str().parse::<i64>().unwrap_or(0),
            )?;
            let bytes_out: i64 = if !raw_bytes.is_empty() && raw_bytes.chars().all(|c| c.is_ascii_digit()) {
                raw_bytes.parse::<i64>().unwrap_or(0)
            } else {
                0
            };
            set(&dict, "bytes_out", bytes_out)?;
            set(&dict, "user_agent", caps.name("ua").map(|m| m.as_str()).unwrap_or(""))?;
            events.push(dict.into());
            continue;
        }

        if let Some(caps) = auth_fail().captures(line) {
            set(&dict, "kind", "auth")?;
            set(&dict, "ts", caps.name("ts").unwrap().as_str())?;
            set(&dict, "ip", caps.name("ip").unwrap().as_str())?;
            set(&dict, "user", caps.name("user").unwrap().as_str())?;
            events.push(dict.into());
            continue;
        }

        if let Some(caps) = sudo_line().captures(line) {
            let cmd = caps.name("cmd").unwrap().as_str();
            let trimmed: String = cmd.chars().take(120).collect();
            set(&dict, "kind", "sudo")?;
            set(&dict, "ts", caps.name("ts").unwrap().as_str())?;
            set(&dict, "user", caps.name("user").unwrap().as_str())?;
            set(&dict, "cmd", trimmed)?;
            events.push(dict.into());
            continue;
        }

        if let Some(first) = line.split_whitespace().next() {
            if is_plain_ip(first) {
                let path = line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                set(&dict, "kind", "plain")?;
                set(&dict, "ip", first)?;
                set(&dict, "path", path)?;
                events.push(dict.into());
                continue;
            }
        }

        skipped += 1;
    }

    let _ = source;
    Ok((events, skipped))
}

/// Entropi Shannon per karakter, sama dengan `features.shannon_entropy`.
#[pyfunction]
fn shannon_entropy(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for ch in text.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    let total = text.chars().count() as f64;
    let mut entropy = 0.0;
    for count in counts.values() {
        let p = *count as f64 / total;
        entropy -= p * p.log2();
    }
    entropy
}

#[pymodule]
fn anav_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_lines, m)?)?;
    m.add_function(wrap_pyfunction!(shannon_entropy, m)?)?;
    m.add("__version__", "1.0.0")?;
    Ok(())
}
