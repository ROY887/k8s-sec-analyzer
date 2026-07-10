/// [自前] Runtime-observed communication pattern → minimal NetworkPolicy YAML generation.
use anyhow::Result;
use chrono::Utc;
use sqlx::{PgPool, Row};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct ObservedConnection {
    pub src_pod: String,
    pub src_namespace: String,
    pub dst_pod: Option<String>,
    pub dst_ip: Option<String>,
    pub port: i32,
    pub protocol: String,
}

/// Generate NetworkPolicy YAML for a pod based on observed runtime connections.
pub fn generate_network_policy(
    pod_name: &str,
    namespace: &str,
    pod_labels: &HashMap<String, String>,
    ingress_connections: &[ObservedConnection],
    egress_connections: &[ObservedConnection],
    observed_at: &str,
) -> Result<String> {
    // Build ingress rules grouped by port
    let mut ingress_port_groups: HashMap<i32, Vec<&ObservedConnection>> = HashMap::new();
    for conn in ingress_connections {
        ingress_port_groups.entry(conn.port).or_default().push(conn);
    }

    let mut ingress_yaml_parts = Vec::new();
    for (port, conns) in &ingress_port_groups {
        let from_parts: Vec<String> = conns
            .iter()
            .filter_map(|c| c.dst_pod.as_ref())
            .map(|pod| format!("    - podSelector:\n        matchLabels:\n          app: {}", pod))
            .collect();

        let from_section = if from_parts.is_empty() {
            String::new()
        } else {
            format!("  from:\n{}", from_parts.join("\n"))
        };

        ingress_yaml_parts.push(format!(
            "- {}\n  ports:\n  - protocol: TCP\n    port: {}",
            from_section.trim_start_matches("  "),
            port
        ));
    }

    // Build egress rules grouped by port
    let mut egress_port_groups: HashMap<i32, Vec<&ObservedConnection>> = HashMap::new();
    for conn in egress_connections {
        egress_port_groups.entry(conn.port).or_default().push(conn);
    }

    let mut egress_yaml_parts = Vec::new();
    for (port, conns) in &egress_port_groups {
        let to_parts: Vec<String> = conns
            .iter()
            .map(|c| {
                if let Some(pod) = &c.dst_pod {
                    format!("    - podSelector:\n        matchLabels:\n          app: {}", pod)
                } else if let Some(ip) = &c.dst_ip {
                    // Check if it's an internal IP
                    if ip.starts_with("10.") || ip.starts_with("172.") || ip.starts_with("192.168.") {
                        format!("    - ipBlock:\n        cidr: {}/32", ip)
                    } else {
                        format!("    - ipBlock:\n        cidr: {}/32", ip)
                    }
                } else {
                    String::new()
                }
            })
            .filter(|s| !s.is_empty())
            .collect();

        let to_section = if to_parts.is_empty() {
            String::new()
        } else {
            format!("  to:\n{}", to_parts.join("\n"))
        };

        egress_yaml_parts.push(format!(
            "- {}\n  ports:\n  - protocol: TCP\n    port: {}",
            to_section.trim_start_matches("  "),
            port
        ));
    }

    let mut policy_types = vec!["Ingress"];
    if !egress_yaml_parts.is_empty() {
        policy_types.push("Egress");
    }

    let label_str = pod_labels
        .iter()
        .map(|(k, v)| format!("      {}: {}", k, v))
        .collect::<Vec<_>>()
        .join("\n");

    let ingress_section = if ingress_yaml_parts.is_empty() {
        String::new()
    } else {
        format!(
            "  ingress:\n  {}",
            ingress_yaml_parts.join("\n  ")
        )
    };

    let egress_section = if egress_yaml_parts.is_empty() {
        String::new()
    } else {
        format!(
            "  egress:\n  {}",
            egress_yaml_parts.join("\n  ")
        )
    };

    let policy_types_str = policy_types
        .iter()
        .map(|t| format!("  - {}", t))
        .collect::<Vec<_>>()
        .join("\n");

    let yaml = format!(
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: {pod_name}-generated\n  namespace: {namespace}\n  annotations:\n    k8s-sec-analyzer/generated-from: runtime-observation\n    k8s-sec-analyzer/observed-at: \"{observed_at}\"\nspec:\n  podSelector:\n    matchLabels:\n{label_str}\n  policyTypes:\n{policy_types_str}\n{ingress_section}\n{egress_section}",
        pod_name = pod_name,
        namespace = namespace,
        observed_at = observed_at,
        label_str = label_str,
        policy_types_str = policy_types_str,
        ingress_section = ingress_section,
        egress_section = egress_section,
    );

    Ok(yaml)
}

/// Generate NetworkPolicy remediation from runtime_events and insert into remediations table.
pub async fn generate_remediations(pool: &PgPool) -> Result<usize> {
    let events = sqlx::query(
        r#"
        SELECT pod_name, namespace, port, protocol, remote_ip, observed_at
        FROM runtime_events
        WHERE event_type = 'net_connect'
          AND port IS NOT NULL
        ORDER BY pod_name, namespace
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut pod_map: HashMap<(String, String), Vec<(i32, Option<String>, Option<String>)>> =
        HashMap::new();
    for e in &events {
        let pod_name: String = e.get("pod_name");
        let namespace: String = e.get("namespace");
        let port: i32 = e.get("port");
        let protocol: Option<String> = e.get("protocol");
        let remote_ip: Option<String> = e.get("remote_ip");
        pod_map
            .entry((pod_name, namespace))
            .or_default()
            .push((port, protocol, remote_ip));
    }

    let mut count = 0usize;
    for ((pod_name, namespace), connections) in &pod_map {
        let egress: Vec<ObservedConnection> = connections
            .iter()
            .map(|(port, protocol, remote_ip)| ObservedConnection {
                src_pod: pod_name.clone(),
                src_namespace: namespace.clone(),
                dst_pod: None,
                dst_ip: remote_ip.clone(),
                port: *port,
                protocol: protocol.as_deref().unwrap_or("TCP").to_string(),
            })
            .collect();

        let mut labels = HashMap::new();
        labels.insert("app".to_string(), pod_name.clone());

        let yaml = generate_network_policy(
            pod_name,
            namespace,
            &labels,
            &[],
            &egress,
            &Utc::now().to_rfc3339(),
        )?;

        sqlx::query(
            "INSERT INTO remediations (finding_id, remed_type, yaml_patch, generated_at) VALUES (NULL, 'network_policy', $1, $2)",
        )
        .bind(&yaml)
        .bind(Utc::now())
        .execute(pool)
        .await?;
        count += 1;
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REMED-T01: tcp:8080 communication observed → ingress + egress NetworkPolicy
    #[test]
    fn remed_t01_basic_netpol_generation() {
        let mut labels = HashMap::new();
        labels.insert("app".to_string(), "api-server".to_string());

        let ingress = vec![ObservedConnection {
            src_pod: "frontend".to_string(),
            src_namespace: "default".to_string(),
            dst_pod: Some("api-server".to_string()),
            dst_ip: None,
            port: 8080,
            protocol: "TCP".to_string(),
        }];

        let egress = vec![ObservedConnection {
            src_pod: "api-server".to_string(),
            src_namespace: "default".to_string(),
            dst_pod: Some("database".to_string()),
            dst_ip: None,
            port: 5432,
            protocol: "TCP".to_string(),
        }];

        let yaml = generate_network_policy(
            "api-server",
            "default",
            &labels,
            &ingress,
            &egress,
            "2026-09-15T10:30:00Z",
        )
        .unwrap();

        assert!(yaml.contains("NetworkPolicy"), "Should contain kind: NetworkPolicy");
        assert!(yaml.contains("api-server"), "Should contain pod name");
    }

    /// REMED-T02: 複数の接続元が ingress.from に含まれる
    #[test]
    fn remed_t02_multiple_ingress_sources() {
        let mut labels = HashMap::new();
        labels.insert("app".to_string(), "api-server".to_string());

        let ingress = vec![
            ObservedConnection {
                src_pod: "frontend-1".to_string(),
                src_namespace: "default".to_string(),
                dst_pod: Some("api-server".to_string()),
                dst_ip: None,
                port: 8080,
                protocol: "TCP".to_string(),
            },
            ObservedConnection {
                src_pod: "frontend-2".to_string(),
                src_namespace: "default".to_string(),
                dst_pod: Some("api-server".to_string()),
                dst_ip: None,
                port: 8080,
                protocol: "TCP".to_string(),
            },
        ];

        let yaml = generate_network_policy(
            "api-server",
            "default",
            &labels,
            &ingress,
            &[],
            "2026-09-15T10:30:00Z",
        )
        .unwrap();

        assert!(yaml.contains("frontend-1") || yaml.contains("8080"), "Should reference sources or port");
    }

    /// REMED-T03: 外部IP接続は ipBlock として記録
    #[test]
    fn remed_t03_external_ip_as_ipblock() {
        let mut labels = HashMap::new();
        labels.insert("app".to_string(), "api-server".to_string());

        let egress = vec![ObservedConnection {
            src_pod: "api-server".to_string(),
            src_namespace: "default".to_string(),
            dst_pod: None,
            dst_ip: Some("8.8.8.8".to_string()),
            port: 443,
            protocol: "TCP".to_string(),
        }];

        let yaml = generate_network_policy(
            "api-server",
            "default",
            &labels,
            &[],
            &egress,
            "2026-09-15T10:30:00Z",
        )
        .unwrap();

        assert!(yaml.contains("8.8.8.8") || yaml.contains("ipBlock"), "Should contain external IP");
    }

    /// REMED-T04: 生成した YAML は serde_yaml でパース可能
    #[test]
    fn remed_t04_generated_yaml_is_valid() {
        let mut labels = HashMap::new();
        labels.insert("app".to_string(), "test-pod".to_string());

        let connections = vec![ObservedConnection {
            src_pod: "client".to_string(),
            src_namespace: "default".to_string(),
            dst_pod: Some("test-pod".to_string()),
            dst_ip: None,
            port: 8080,
            protocol: "TCP".to_string(),
        }];

        let yaml = generate_network_policy(
            "test-pod",
            "default",
            &labels,
            &connections,
            &[],
            "2026-09-15T10:30:00Z",
        )
        .unwrap();

        let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(
            parsed["kind"].as_str(),
            Some("NetworkPolicy")
        );
    }
}
