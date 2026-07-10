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

impl FalcoEvent {
    /// Classify the event type from the rule name.
    pub fn event_type(&self) -> EventType {
        let rule = self.rule.as_deref().unwrap_or("");
        if rule.contains("Port Listen") || rule.contains("port_listen") {
            EventType::PortListen
        } else if rule.contains("Shell") || rule.contains("exec") || rule.contains("Exec") {
            EventType::Exec
        } else if rule.contains("Connect") || rule.contains("connect") {
            EventType::NetConnect
        } else {
            EventType::Other(rule.to_string())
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

    pub fn port(&self) -> Option<i32> {
        self.output_fields
            .as_ref()
            .and_then(|f| f.source_port.as_ref())
            .and_then(|v| match v {
                serde_json::Value::Number(n) => n.as_i64().map(|p| p as i32),
                serde_json::Value::String(s) => s.parse().ok(),
                _ => None,
            })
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
}
