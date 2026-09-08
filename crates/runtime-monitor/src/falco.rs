/// Falco JSON event structures.
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct FalcoEvent {
    #[serde(rename = "output")]
    pub output: Option<String>,
    #[serde(rename = "priority")]
    pub priority: Option<String>,
    #[serde(rename = "rule")]
    pub rule: Option<String>,
    #[serde(rename = "time")]
    pub time: Option<String>,
    #[serde(rename = "output_fields")]
    pub output_fields: Option<FalcoOutputFields>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct FalcoOutputFields {
    #[serde(rename = "k8s.pod.name")]
    pub pod_name: Option<String>,
    #[serde(rename = "k8s.ns.name")]
    pub namespace: Option<String>,
    #[serde(rename = "fd.sport")]
    pub source_port: Option<serde_json::Value>,
    #[serde(rename = "fd.rport")]
    pub remote_port: Option<serde_json::Value>,
    #[serde(rename = "fd.l4proto")]
    pub protocol: Option<String>,
    #[serde(rename = "fd.rip")]
    pub remote_ip: Option<String>,
    #[serde(rename = "proc.name")]
    pub process_name: Option<String>,
    #[serde(rename = "proc.cmdline")]
    pub cmdline: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EventType {
    PortListen,
    Exec,
    NetConnect,
    Other(String),
}

/// 乖離検知の観測側を供給する自作ルール（`rules/custom_falco_rules.yaml`）の名前。
/// ここに載っているルールだけが乖離検知の対象になる。
const RULE_PORT_LISTEN: &str = "Unexpected Port Listen";
const RULE_PROCESS_EXEC: &str = "Unexpected Process Exec";
const RULE_NET_CONNECT: &str = "Unexpected Network Connection";

impl FalcoEvent {
    /// ルール名の完全一致でイベント種別を分類する。
    ///
    /// 部分一致にしてはならない。Falco は既定ルールセット（`falco_rules.yaml`）も
    /// 同時に読み込むため、たとえば名前に "connection" を含む既定ルールが
    /// `net_connect` として取り込まれ、`policy_violation` の観測側に混入する。
    /// 自作ルール以外はすべて `Other` とし、乖離判定の対象から外す。
    pub fn event_type(&self) -> EventType {
        match self.rule.as_deref().unwrap_or("") {
            RULE_PORT_LISTEN => EventType::PortListen,
            RULE_PROCESS_EXEC => EventType::Exec,
            RULE_NET_CONNECT => EventType::NetConnect,
            other => EventType::Other(other.to_string()),
        }
    }

    pub fn event_type_str(&self) -> &'static str {
        match self.event_type() {
            EventType::PortListen => "port_listen",
            EventType::Exec => "exec",
            EventType::NetConnect => "net_connect",
            EventType::Other(_) => "other",
        }
    }

    /// 突合に使うポート。イベント種別によって意味のあるポートが違う。
    ///
    /// - `PortListen`: 待ち受けたポート＝発信元ポート `fd.sport`
    /// - `NetConnect`: 接続先ポート＝宛先ポート `fd.rport`。
    ///   NetworkPolicy の egress ルールは宛先ポートで許可を与えるため、
    ///   ここで `fd.sport`（エフェメラルポート）を返すと突合が必ず外れ、
    ///   許可済みの通信まで `policy_violation` になる。
    pub fn port(&self) -> Option<i32> {
        let fields = self.output_fields.as_ref()?;
        let raw = match self.event_type() {
            EventType::NetConnect => fields.remote_port.as_ref(),
            _ => fields.source_port.as_ref(),
        }?;
        parse_port(raw)
    }
}

/// Falco は数値でも文字列でもポートを出すため両方を受ける。
fn parse_port(v: &serde_json::Value) -> Option<i32> {
    match v {
        serde_json::Value::Number(n) => n.as_i64().map(|p| p as i32),
        serde_json::Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// Parse a single line of Falco JSON output.
pub fn parse_falco_line(line: &str) -> Option<FalcoEvent> {
    serde_json::from_str(line).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RT-T03: Unexpected Port Listen event parsing
    #[test]
    fn rt_t03_parse_port_listen_event() {
        let json = r#"{
            "output": "Unexpected port listen (pod=api-server ns=default port=9090 proto=TCP image=myapp)",
            "priority": "WARNING",
            "rule": "Unexpected Port Listen",
            "time": "2026-09-15T10:30:00Z",
            "output_fields": {
                "k8s.pod.name": "api-server",
                "k8s.ns.name": "default",
                "fd.sport": 9090,
                "fd.l4proto": "TCP"
            }
        }"#;
        let event = parse_falco_line(json).unwrap();
        assert_eq!(event.event_type(), EventType::PortListen);
        assert_eq!(event.port(), Some(9090));
        assert_eq!(
            event
                .output_fields
                .as_ref()
                .and_then(|f| f.pod_name.as_deref()),
            Some("api-server")
        );
    }

    /// RT-T02: Invalid JSON line → None
    #[test]
    fn rt_t02_invalid_json_returns_none() {
        let result = parse_falco_line("this is not json {{{");
        assert!(result.is_none());
    }

    /// RT-T06: 既定ルールセットのイベントは自作ルールに化けない。
    /// 部分一致分類だと "connection" を含む名前が net_connect として
    /// policy_violation の観測側へ混入していた。
    #[test]
    fn rt_t06_builtin_rules_classify_as_other() {
        for name in [
            "Unexpected outbound connection destination",
            "Terminal shell in container",
            "Launch Privileged Container",
            "Read sensitive file untrusted",
        ] {
            let json = format!(
                r#"{{"rule":"{name}","output_fields":{{"k8s.pod.name":"p","fd.rport":443}}}}"#
            );
            let event = parse_falco_line(&json).unwrap();
            assert_eq!(
                event.event_type_str(),
                "other",
                "既定ルール '{name}' が乖離検知の観測側に混入している"
            );
        }
    }

    /// RT-T07: net_connect は宛先ポート（fd.rport）を使う。
    /// 発信元ポートを返すと NetworkPolicy の egress 突合が必ず外れる。
    #[test]
    fn rt_t07_net_connect_uses_remote_port() {
        let json = r#"{
            "rule": "Unexpected Network Connection",
            "output_fields": {
                "k8s.pod.name": "api-server-7d4f9c8b6-xk2p9",
                "k8s.ns.name": "default",
                "fd.rip": "10.0.5.20",
                "fd.rport": 5432,
                "fd.sport": 51234,
                "fd.l4proto": "TCP"
            }
        }"#;
        let event = parse_falco_line(json).unwrap();
        assert_eq!(event.event_type(), EventType::NetConnect);
        assert_eq!(event.port(), Some(5432), "宛先ポートを返すべき");
    }

    /// RT-T08: port_listen は従来どおり発信元ポート（fd.sport）を使う。
    #[test]
    fn rt_t08_port_listen_uses_source_port() {
        let json = r#"{
            "rule": "Unexpected Port Listen",
            "output_fields": {"k8s.pod.name": "p", "fd.sport": "9090", "fd.rport": 0}
        }"#;
        let event = parse_falco_line(json).unwrap();
        assert_eq!(event.port(), Some(9090));
    }

    /// RT-T09: exec イベントから process_name が取れる。
    /// 以前の exec ルールは output に %proc.name を含めておらず、
    /// process_name が常に NULL になって unknown_process が発火しなかった。
    #[test]
    fn rt_t09_exec_carries_process_name_and_namespace() {
        let json = r#"{
            "rule": "Unexpected Process Exec",
            "output_fields": {
                "k8s.pod.name": "web-0",
                "k8s.ns.name": "production",
                "proc.name": "nc",
                "proc.cmdline": "nc -l 4444"
            }
        }"#;
        let event = parse_falco_line(json).unwrap();
        let f = event.output_fields.as_ref().unwrap();
        assert_eq!(event.event_type(), EventType::Exec);
        assert_eq!(f.process_name.as_deref(), Some("nc"));
        assert_eq!(f.namespace.as_deref(), Some("production"));
    }

    /// RT-T10: 自作ルールの output に、突合で必要なフィールドが実際に含まれている。
    /// `output` に書いたフィールドしか output_fields に載らないため、
    /// ルール定義の側が欠けると検知が静かに死ぬ。
    #[test]
    fn rt_t10_custom_rules_emit_required_fields() {
        let yaml = include_str!("../../../rules/custom_falco_rules.yaml");
        for (rule, required) in [
            (RULE_PORT_LISTEN, vec!["%k8s.pod.name", "%k8s.ns.name", "%fd.sport"]),
            (RULE_PROCESS_EXEC, vec!["%k8s.pod.name", "%k8s.ns.name", "%proc.name"]),
            (RULE_NET_CONNECT, vec!["%k8s.pod.name", "%k8s.ns.name", "%fd.rip", "%fd.rport"]),
        ] {
            let start = yaml
                .find(&format!("- rule: {rule}"))
                .unwrap_or_else(|| panic!("ルール '{rule}' が定義されていない"));
            let block = &yaml[start..];
            let end = block[1..].find("\n- rule:").map(|i| i + 1).unwrap_or(block.len());
            let block = &block[..end];
            for field in required {
                assert!(
                    block.contains(field),
                    "ルール '{rule}' の output に {field} が無い（output_fields に載らず突合できない）"
                );
            }
        }
    }
}
