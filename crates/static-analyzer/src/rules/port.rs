/// [補完] Service port × NetworkPolicy consistency check.
use crate::db::{insert_finding, Finding};
use crate::manifest::{K8sResource, NetworkPolicyResource, ServiceResource};
use anyhow::Result;
use sqlx::PgPool;

/// Scan resources for NodePort/LoadBalancer services without matching NetworkPolicy.
pub async fn scan_port_policy(
    resources: &[K8sResource],
    origins: &crate::manifest::OriginIndex,
    pool: &PgPool,
) -> Result<usize> {
    let findings = collect_port_findings(resources);
    let mut count = 0usize;
    for mut f in findings {
        f.attach_origin(origins);
        insert_finding(pool, &f).await?;
        count += 1;
    }
    Ok(count)
}

/// Pure logic (no DB) — returns findings for the given resource list.
pub fn collect_port_findings(resources: &[K8sResource]) -> Vec<Finding> {
    let services: Vec<&ServiceResource> = resources
        .iter()
        .filter_map(|r| {
            if let K8sResource::Service(s) = r {
                Some(s)
            } else {
                None
            }
        })
        .collect();

    let netpols: Vec<&NetworkPolicyResource> = resources
        .iter()
        .filter_map(|r| {
            if let K8sResource::NetworkPolicy(np) = r {
                Some(np)
            } else {
                None
            }
        })
        .collect();

    let mut findings = Vec::new();

    for svc in &services {
        let spec = match &svc.spec {
            Some(s) => s,
            None => continue,
        };
        let svc_type = spec.service_type.as_deref().unwrap_or("ClusterIP");
        if svc_type != "NodePort" && svc_type != "LoadBalancer" {
            continue;
        }

        let svc_namespace = svc.metadata.namespace.as_deref().unwrap_or("default");
        let svc_name = svc.metadata.name.as_deref().unwrap_or("unknown");

        for svc_port in &spec.ports {
            let port_num = svc_port.port.unwrap_or(0);
            if port_num == 0 {
                continue;
            }

            // Find NetworkPolicy in same namespace that covers this port
            let matching_np = netpols.iter().find(|np| {
                let np_namespace = np.metadata.namespace.as_deref().unwrap_or("default");
                if np_namespace != svc_namespace {
                    return false;
                }
                let np_spec = match &np.spec {
                    Some(s) => s,
                    None => return false,
                };
                np_spec.ingress.iter().any(|rule| {
                    if rule.ports.is_empty() {
                        return true; // Rule allows all ports
                    }
                    rule.ports.iter().any(|p| {
                        match &p.port {
                            Some(serde_yaml::Value::Number(n)) => {
                                n.as_u64().map(|v| v as u16) == Some(port_num)
                            }
                            _ => false,
                        }
                    })
                })
            });

            let (severity, rule_id, title) = match matching_np {
                None => (
                    "HIGH",
                    "PORT-001",
                    format!(
                        "Service '{}' exposes port {} ({}) without any NetworkPolicy",
                        svc_name, port_num, svc_type
                    ),
                ),
                Some(np) => {
                    // NetworkPolicy exists but doesn't cover this specific port
                    let has_port = np.spec.as_ref().map(|s| {
                        s.ingress.iter().any(|rule| {
                            rule.ports.iter().any(|p| {
                                matches!(&p.port, Some(serde_yaml::Value::Number(n))
                                    if n.as_u64().map(|v| v as u16) == Some(port_num))
                            })
                        })
                    }).unwrap_or(false);

                    if !has_port && np.spec.as_ref().map(|s| s.ingress.iter().any(|r| r.ports.is_empty())).unwrap_or(false) {
                        // Has a catch-all rule — port is covered
                        continue;
                    }
                    if has_port {
                        continue;
                    }
                    (
                        "MEDIUM",
                        "PORT-002",
                        format!(
                            "Service '{}' exposes port {} but NetworkPolicy does not explicitly allow it",
                            svc_name, port_num
                        ),
                    )
                }
            };

            findings.push(Finding {
                source: "port-policy".to_string(),
                severity: severity.to_string(),
                resource_kind: Some("Service".to_string()),
                resource_name: Some(svc_name.to_string()),
                namespace: Some(svc_namespace.to_string()),
                rule_id: Some(rule_id.to_string()),
                title,
                detail: Some(serde_json::json!({ "port": port_num, "service_type": svc_type })),
                risk_score: None,
                source_file: None,
                doc_index: None,
            });
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::parse_yaml_str;

    /// NodePort + no NetworkPolicy → PORT-001 HIGH
    #[test]
    fn port_t01_nodeport_no_netpol() {
        let yaml = r#"
apiVersion: v1
kind: Service
metadata:
  name: my-service
  namespace: default
spec:
  type: NodePort
  ports:
  - port: 8080
    nodePort: 30080
  selector:
    app: myapp
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_port_findings(&resources);
        assert!(
            findings.iter().any(|f| f.rule_id.as_deref() == Some("PORT-001")),
            "Expected PORT-001 finding, got: {:?}",
            findings
        );
    }

    /// ClusterIP → no finding
    #[test]
    fn port_t02_clusterip_no_finding() {
        let yaml = r#"
apiVersion: v1
kind: Service
metadata:
  name: my-service
  namespace: default
spec:
  type: ClusterIP
  ports:
  - port: 8080
  selector:
    app: myapp
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_port_findings(&resources);
        assert!(findings.is_empty(), "Expected no findings for ClusterIP service");
    }

    /// NodePort + matching NetworkPolicy → no finding
    #[test]
    fn port_t03_nodeport_with_netpol() {
        let yaml = r#"
apiVersion: v1
kind: Service
metadata:
  name: my-service
  namespace: default
spec:
  type: NodePort
  ports:
  - port: 8080
    nodePort: 30080
  selector:
    app: myapp
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-8080
  namespace: default
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  ingress:
  - ports:
    - protocol: TCP
      port: 8080
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_port_findings(&resources);
        let port001 = findings.iter().filter(|f| f.rule_id.as_deref() == Some("PORT-001")).count();
        assert_eq!(port001, 0, "Expected no PORT-001 when NetworkPolicy covers the port");
    }
}
