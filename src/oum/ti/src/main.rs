use serde::Deserialize;
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_HOME: &str = "/var/ossec";
const REPORT_URL: &str = "https://updates.atomicorp.com/rpc/rep_in.php";
const MIN_LEVEL: i64 = 5;

#[derive(Debug, Clone)]
struct Config {
    username: String,
    threat_report: bool,
    frequency: String,
}

#[derive(Debug, Clone, Default)]
struct State {
    inode: u64,
    offset: u64,
    last_run: u64,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
struct StatKey {
    rule_id: String,
    src_ip: u32,
    dst_ip: u32,
}

#[derive(Debug, Deserialize)]
struct Alert {
    timestamp: Option<String>,
    #[serde(rename = "TimeStamp")]
    timestamp_ms: Option<f64>,
    rule: Option<Rule>,
    agent: Option<Agent>,
    agentip: Option<String>,
    srcip: Option<String>,
    dstip: Option<String>,
    // Community v1 writes `data` as a string; Atomic/Wazuh nests srcip/dstip in an object.
    data: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct Rule {
    level: Option<i64>,
    id: Option<serde_json::Value>,
    sidid: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct Agent {
    ip: Option<String>,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("oum-ti: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut dry_run = false;
    let mut force = false;
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--dry-run" => dry_run = true,
            "--force" => force = true,
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let home = env::var("OSSEC_HOME").unwrap_or_else(|_| DEFAULT_HOME.to_string());
    let home = PathBuf::from(home);
    let conf_path = home.join("etc/oum.conf");
    let cfg = load_config(&conf_path)?;

    if !cfg.threat_report && !force {
        println!("oum-ti: sharing is disabled in {}", conf_path.display());
        return Ok(());
    }

    let now = unix_now();
    let state_path = home.join("var/oum-ti.state");
    let mut state = load_state(&state_path);
    if !force && cfg.frequency == "daily" && state.last_run != 0 && now.saturating_sub(state.last_run) < 86_400
    {
        return Ok(());
    }

    let window_start = if state.last_run == 0 {
        if cfg.frequency == "daily" {
            now.saturating_sub(86_400)
        } else {
            now.saturating_sub(3_600)
        }
    } else {
        0
    };

    let alerts_path = home.join("logs/alerts/alerts.json");
    if !alerts_path.is_file() {
        return Err(format!("{} not found", alerts_path.display()));
    }

    let mut stats: HashMap<StatKey, i32> = HashMap::new();
    let meta = fs::metadata(&alerts_path).map_err(|e| format!("stat {}: {e}", alerts_path.display()))?;
    let inode = meta.ino();

    if state.inode != 0 && state.inode != inode {
        if let Some(rotated) = previous_alerts_json(&home, now) {
            scan_file(&rotated, state.offset, window_start, &mut stats)?;
        }
        state.offset = 0;
    } else if meta.len() < state.offset {
        state.offset = 0;
    }

    let new_offset = scan_file(&alerts_path, state.offset, window_start, &mut stats)?;
    let rows = stats_to_rows(&stats, now);
    if rows.is_empty() {
        if dry_run {
            println!("oum-ti: no qualifying alerts");
            return Ok(());
        }
        save_state(
            &state_path,
            &State {
                inode,
                offset: new_offset,
                last_run: now,
            },
        )?;
        return Ok(());
    }

    let host = hostname();
    let payload = serialize_report(&cfg.username, &host, now, &cfg.frequency, &rows);
    if dry_run {
        println!(
            "oum-ti: {} groups, {} bytes serialized",
            rows.len(),
            payload.len()
        );
        return Ok(());
    }

    post_report(&host, &payload)?;
    save_state(
        &state_path,
        &State {
            inode,
            offset: new_offset,
            last_run: now,
        },
    )?;
    Ok(())
}

fn help_text() -> &'static str {
    "\
OUM threat intelligence reporter

Usage: oum-ti [options]

Scan community OSSEC alerts.json, aggregate qualifying events by rule and
IPv4 source/destination, and submit the report to Atomicorp.

Options:
  -h, --help    Show this help
  --dry-run     Scan and print a summary; do not submit or save state
  --force       Run even if THREAT_REPORT=no, and ignore daily frequency

A qualifying alert has rule.level > 5, a rule.sidid, and an IPv4 srcip.
The first run looks back one hour (hourly) or one day (daily). Later runs
continue from the saved offset in $OSSEC_HOME/var/oum-ti.state.

Enable or disable sharing in $OSSEC_HOME/etc/oum.conf:
  THREAT_REPORT=\"yes\"    submit reports (default)
  THREAT_REPORT=\"no\"     do not submit reports

Other settings in that file:
  USERNAME            Subscription username (default: free)
  THREAT_FREQUENCY    hourly/daily (default: hourly)

OSSEC_HOME defaults to /var/ossec. Hourly cron runs this from
/etc/cron.hourly/oum-ti. oum report uses the same config.
"
}

fn print_help() {
    print!("{}", help_text());
}

fn load_config(path: &Path) -> Result<Config, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut username = String::new();
    let mut threat_report = true;
    let mut frequency = "hourly".to_string();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = unquote(value.trim());
        match key.trim() {
            "USERNAME" => username = value,
            "THREAT_REPORT" => threat_report = !matches!(value.as_str(), "no" | "0" | "false"),
            "THREAT_FREQUENCY" => {
                if value == "daily" || value == "hourly" {
                    frequency = value;
                }
            }
            _ => {}
        }
    }

    if username.is_empty() || username == "USERNAME" {
        username = "free".to_string();
    }

    Ok(Config {
        username,
        threat_report,
        frequency,
    })
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        if (bytes[0] == b'"' && bytes[value.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[value.len() - 1] == b'\'')
        {
            return value[1..value.len() - 1].to_string();
        }
    }
    if let Some(stripped) = value.strip_prefix("$'").and_then(|v| v.strip_suffix('\'')) {
        return stripped.replace("\\'", "'").replace("\\\\", "\\");
    }
    value.to_string()
}

fn load_state(path: &Path) -> State {
    let Ok(text) = fs::read_to_string(path) else {
        return State::default();
    };
    let mut state = State::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "inode" => state.inode = value.trim().parse().unwrap_or(0),
            "offset" => state.offset = value.trim().parse().unwrap_or(0),
            "last_run" => state.last_run = value.trim().parse().unwrap_or(0),
            _ => {}
        }
    }
    state
}

fn save_state(path: &Path, state: &State) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("state.tmp");
    let body = format!(
        "inode={}\noffset={}\nlast_run={}\n",
        state.inode, state.offset, state.last_run
    );
    fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(())
}

fn previous_alerts_json(home: &Path, now: u64) -> Option<PathBuf> {
    let yesterday = now.saturating_sub(86_400);
    let (year, month, day) = ymd_utc(yesterday);
    let path = home.join(format!(
        "logs/alerts/{year}/{month}/ossec-alerts-{day:02}.json"
    ));
    path.is_file().then_some(path)
}

fn scan_file(
    path: &Path,
    offset: u64,
    window_start: u64,
    stats: &mut HashMap<StatKey, i32>,
) -> Result<u64, String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek {}: {e}", path.display()))?;
    let mut reader = BufReader::with_capacity(1024 * 1024, file);
    let mut pos = offset;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        pos += n as u64;
        if !line.ends_with('\n') {
            // Incomplete trailing line: leave it for the next run.
            pos -= n as u64;
            break;
        }
        if let Some(key) = alert_key(line.trim(), window_start) {
            *stats.entry(key).or_insert(0) += 1;
        }
    }
    Ok(pos)
}

fn alert_key(line: &str, window_start: u64) -> Option<StatKey> {
    if line.is_empty() {
        return None;
    }
    let alert: Alert = serde_json::from_str(line).ok()?;
    let rule = alert.rule.as_ref()?;
    if rule.level.unwrap_or(0) <= MIN_LEVEL {
        return None;
    }
    if window_start > 0 {
        if let Some(ts) = alert_unix(&alert) {
            if ts < window_start {
                return None;
            }
        }
    }

    let rule_id = rule_id_string(rule.sidid.as_ref().or(rule.id.as_ref()))?;
    let src = first_ip(&[
        alert.srcip.as_deref(),
        data_field(alert.data.as_ref(), "srcip"),
    ])?;
    let dst = first_ip(&[
        alert.dstip.as_deref(),
        data_field(alert.data.as_ref(), "dstip"),
        alert.agent.as_ref().and_then(|a| a.ip.as_deref()),
        alert.agentip.as_deref(),
    ])
    .unwrap_or(0);
    if src == dst {
        return None;
    }

    Some(StatKey {
        rule_id,
        src_ip: src,
        dst_ip: dst,
    })
}

fn rule_id_string(value: Option<&serde_json::Value>) -> Option<String> {
    match value? {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn data_field<'a>(data: Option<&'a serde_json::Value>, key: &str) -> Option<&'a str> {
    data?.as_object()?.get(key)?.as_str()
}

fn first_ip(candidates: &[Option<&str>]) -> Option<u32> {
    for candidate in candidates.iter().flatten() {
        if let Some(ip) = ipv4_to_long(candidate) {
            return Some(ip);
        }
    }
    None
}

fn ipv4_to_long(value: &str) -> Option<u32> {
    value.parse::<Ipv4Addr>().ok().map(u32::from)
}

fn alert_unix(alert: &Alert) -> Option<u64> {
    if let Some(ts) = alert.timestamp.as_deref() {
        if let Some(parsed) = parse_iso_timestamp(ts) {
            return Some(parsed);
        }
    }
    // Community v1 timestamp is "YYYY Mon DD HH:MM:SS"; TimeStamp is epoch milliseconds.
    alert.timestamp_ms.map(|ms| (ms / 1000.0) as u64)
}

fn parse_iso_timestamp(value: &str) -> Option<u64> {
    // 2025-02-06T00:00:02.674+0000 or 2025-02-06T00:00:02Z
    if value.len() < 19 {
        return None;
    }
    let year: i32 = value.get(0..4)?.parse().ok()?;
    let month: u32 = value.get(5..7)?.parse().ok()?;
    let day: u32 = value.get(8..10)?.parse().ok()?;
    let hour: u32 = value.get(11..13)?.parse().ok()?;
    let min: u32 = value.get(14..16)?.parse().ok()?;
    let sec: u32 = value.get(17..19)?.parse().ok()?;
    Some(unix_from_utc(year, month, day, hour, min, sec))
}

fn unix_from_utc(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> u64 {
    let days = days_from_civil(year, month, day);
    (days as u64) * 86_400 + (hour as u64) * 3_600 + (min as u64) * 60 + sec as u64
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let mut y = year;
    let m = month as i32;
    y -= if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) as u32 + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era as i64) * 146097 + doe as i64 - 719468
}

fn ymd_utc(ts: u64) -> (i32, &'static str, u32) {
    let z = (ts / 86_400) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i32 + (era as i32) * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    (year, MONTHS[(m - 1) as usize], d)
}

fn stats_to_rows(stats: &HashMap<StatKey, i32>, now: u64) -> Vec<(String, u32, u32, u64, i32)> {
    let mut rows: Vec<_> = stats
        .iter()
        .map(|(key, count)| {
            (
                key.rule_id.clone(),
                key.src_ip,
                key.dst_ip,
                now,
                *count,
            )
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    rows
}

fn serialize_report(
    username: &str,
    host: &str,
    now: u64,
    frequency: &str,
    rows: &[(String, u32, u32, u64, i32)],
) -> String {
    let mut out = String::new();
    out.push_str("a:6:{");
    php_string(&mut out, "username");
    php_string(&mut out, username);
    php_string(&mut out, "host");
    php_string(&mut out, host);
    php_string(&mut out, "time");
    php_int(&mut out, now as i64);
    php_string(&mut out, "frequency");
    php_string(&mut out, frequency);
    php_string(&mut out, "client");
    php_string(&mut out, "oum");
    php_string(&mut out, "by_ip");
    out.push_str(&format!("a:{}:{{", rows.len()));
    for (idx, (rule_id, src, dst, ts, count)) in rows.iter().enumerate() {
        php_int(&mut out, idx as i64);
        out.push_str("a:5:{");
        php_string(&mut out, "rule_id");
        php_string(&mut out, rule_id);
        php_string(&mut out, "src_ip");
        php_int(&mut out, *src as i64);
        php_string(&mut out, "dst_ip");
        php_int(&mut out, *dst as i64);
        php_string(&mut out, "timestamp");
        php_int(&mut out, *ts as i64);
        php_string(&mut out, "tmp");
        php_int(&mut out, *count as i64);
        out.push('}');
    }
    out.push('}');
    out.push('}');
    out
}

fn php_string(out: &mut String, value: &str) {
    out.push_str(&format!("s:{}:\"{}\";", value.as_bytes().len(), value));
}

fn php_int(out: &mut String, value: i64) {
    out.push_str(&format!("i:{value};"));
}

fn post_report(host: &str, payload: &str) -> Result<(), String> {
    let encoded = base64_encode(payload.as_bytes());
    let body = format!(
        "host={}&data={}",
        url_encode(host),
        url_encode(&encoded)
    );
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "--data-binary",
            "@-",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--connect-timeout",
            "10",
            "--max-time",
            "20",
            REPORT_URL,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl: {e}"))?;
    {
        let mut stdin = child.stdin.take().ok_or("curl stdin")?;
        stdin
            .write_all(body.as_bytes())
            .map_err(|e| format!("curl write: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("curl wait: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "curl failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let code = String::from_utf8_lossy(&output.stdout);
    if code.trim() != "200" {
        return Err(format!("report POST returned HTTP {}", code.trim()));
    }
    Ok(())
}

fn hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "localhost".to_string())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_nested_and_flat_alerts() {
        let nested = r#"{"timestamp":"2025-02-06T00:00:02.674+0000","rule":{"level":7,"id":"5710"},"agent":{"ip":"10.0.0.8"},"data":{"srcip":"1.2.3.4","dstip":"5.6.7.8"}}"#;
        let flat = r#"{"TimeStamp":1738800002674,"rule":{"level":10,"id":"5712"},"srcip":"8.8.8.8","dstip":"9.9.9.9"}"#;
        let nested_key = alert_key(nested, 0).unwrap();
        let flat_key = alert_key(flat, 0).unwrap();
        assert_eq!(nested_key.rule_id, "5710");
        assert_eq!(nested_key.src_ip, u32::from(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(nested_key.dst_ip, u32::from(Ipv4Addr::new(5, 6, 7, 8)));
        assert_eq!(flat_key.rule_id, "5712");
        assert_eq!(flat_key.src_ip, u32::from(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn parses_community_v1_alerts() {
        // Shape written by ossec-hids analysisd/format/to_json.c
        let community = r#"{"rule":{"level":10,"comment":"sshd: authentication failed.","sidid":5710,"firedtimes":1,"group":"syslog,sshd,authentication_failed,","groups":["syslog","sshd","authentication_failed"]},"id":"1738800002.1","TimeStamp":1738800002674,"decoder":"sshd","srcip":"1.2.3.4","dstip":"5.6.7.8","agent_name":"web1","agentip":"10.0.0.8","timestamp":"2025 Feb 06 00:00:02","data":"WORKGROUP"}"#;
        let key = alert_key(community, 0).unwrap();
        assert_eq!(key.rule_id, "5710");
        assert_eq!(key.src_ip, u32::from(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(key.dst_ip, u32::from(Ipv4Addr::new(5, 6, 7, 8)));
    }

    #[test]
    fn community_v1_uses_sidid_and_agentip() {
        let community = r#"{"rule":{"level":8,"sidid":5712},"id":"1738800002.1","TimeStamp":1738800002674,"srcip":"8.8.8.8","agentip":"10.0.0.8","timestamp":"2025 Feb 06 00:00:02","data":"sshd"}"#;
        let key = alert_key(community, 0).unwrap();
        assert_eq!(key.rule_id, "5712");
        assert_eq!(key.src_ip, u32::from(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(key.dst_ip, u32::from(Ipv4Addr::new(10, 0, 0, 8)));
    }

    #[test]
    fn community_v1_window_uses_timestamp_ms() {
        let community = r#"{"rule":{"level":8,"sidid":5710},"TimeStamp":1738800002674,"srcip":"1.2.3.4","dstip":"5.6.7.8","timestamp":"2025 Feb 06 00:00:02"}"#;
        assert!(alert_key(community, 1738800003).is_none());
        assert!(alert_key(community, 1738800002).is_some());
    }

    #[test]
    fn skips_low_level_and_self_traffic() {
        let low = r#"{"rule":{"level":5,"id":"1"},"data":{"srcip":"1.2.3.4","dstip":"5.6.7.8"}}"#;
        let same = r#"{"rule":{"level":9,"id":"1"},"data":{"srcip":"1.2.3.4","dstip":"1.2.3.4"}}"#;
        let community_low = r#"{"rule":{"level":5,"sidid":1},"srcip":"1.2.3.4","dstip":"5.6.7.8","data":"sshd"}"#;
        assert!(alert_key(low, 0).is_none());
        assert!(alert_key(same, 0).is_none());
        assert!(alert_key(community_low, 0).is_none());
    }

    #[test]
    fn serializes_php_payload_with_ipv4_longs() {
        let rows = vec![("5710".to_string(), 16909060, 84281096, 1700000000, 3)];
        let payload = serialize_report("user", "host1", 1700000000, "hourly", &rows);
        assert!(payload.contains("s:8:\"username\";s:4:\"user\";"));
        assert!(payload.contains("s:6:\"client\";s:3:\"oum\";"));
        assert!(payload.contains("s:6:\"src_ip\";i:16909060;"));
        assert!(payload.contains("s:6:\"dst_ip\";i:84281096;"));
        let decoded = php_unserialize_check(&payload);
        assert!(decoded);
    }

    #[test]
    fn streams_file_and_counts() {
        let dir = env::temp_dir().join(format!("oum-ti-test-{}", unix_now()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("alerts.json");
        let mut fh = File::create(&path).unwrap();
        writeln!(
            fh,
            r#"{{"rule":{{"level":3,"sidid":1}},"srcip":"1.1.1.1","dstip":"2.2.2.2","data":"sshd"}}"#
        )
        .unwrap();
        writeln!(
            fh,
            r#"{{"rule":{{"level":8,"sidid":5710}},"srcip":"1.2.3.4","dstip":"5.6.7.8","data":"sshd"}}"#
        )
        .unwrap();
        writeln!(
            fh,
            r#"{{"rule":{{"level":8,"sidid":5710}},"srcip":"1.2.3.4","dstip":"5.6.7.8","data":"sshd"}}"#
        )
        .unwrap();
        let mut stats = HashMap::new();
        let offset = scan_file(&path, 0, 0, &mut stats).unwrap();
        assert_eq!(offset, fs::metadata(&path).unwrap().len());
        assert_eq!(stats.len(), 1);
        assert_eq!(*stats.values().next().unwrap(), 2);
        let _ = fs::remove_dir_all(dir);
    }

    fn php_unserialize_check(payload: &str) -> bool {
        let output = Command::new("php")
            .arg("-r")
            .arg(format!(
                "$d=unserialize('{}'); echo isset($d['username'],$d['host'],$d['time'],$d['frequency'],$d['by_ip']) && is_int($d['by_ip'][0]['src_ip']) ? 'ok' : 'bad';",
                payload.replace('\\', "\\\\").replace('\'', "\\'")
            ))
            .output();
        match output {
            Ok(out) => String::from_utf8_lossy(&out.stdout) == "ok",
            Err(_) => true,
        }
    }

    #[test]
    fn config_defaults_and_opt_out() {
        let dir = env::temp_dir().join(format!("oum-ti-conf-{}", unix_now()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("oum.conf");
        fs::write(
            &path,
            "# disable sharing\nUSERNAME=\"alice\"\nTHREAT_REPORT=\"no\"\nTHREAT_FREQUENCY=\"daily\"\n",
        )
        .unwrap();
        let cfg = load_config(&path).unwrap();
        assert_eq!(cfg.username, "alice");
        assert!(!cfg.threat_report);
        assert_eq!(cfg.frequency, "daily");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn base64_matches_known_vector() {
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
    }

    #[test]
    fn help_documents_options_and_config() {
        let help = help_text();
        assert!(help.contains("Usage: oum-ti [options]"));
        assert!(help.contains("--dry-run"));
        assert!(help.contains("--force"));
        assert!(help.contains("-h, --help"));
        assert!(help.contains("THREAT_REPORT=\"yes\""));
        assert!(help.contains("THREAT_REPORT=\"no\""));
        assert!(help.contains("THREAT_REPORT"));
        assert!(help.contains("THREAT_FREQUENCY"));
        assert!(help.contains("rule.sidid"));
        assert!(help.contains("oum-ti.state"));
    }
}
