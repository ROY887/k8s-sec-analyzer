/// [自前] Multiple Service selector collision detection.
///
/// Detects when multiple Services in the same namespace share an identical selector,
/// which means traffic can reach unintended Pods.
use crate::db::{insert_finding, Finding};
use crate::manifest::{K8sResource, ServiceResource};
use anyhow::Result;
use sqlx::PgPool;
use std::collections::HashMap;

/// Scan resources for selector collisions and insert findings.
pub async fn scan_label_collisions(
    resources: &[K8sResource],
    origins: &crate::manifest::OriginIndex,
    pool: &PgPool,
) -> Result<usize> {
    let findings = collect_label_findings(resources);
    let mut count = 0usize;
    for mut f in findings {
        f.attach_origin(origins);
        insert_finding(pool, &f).await?;
        count += 1;
    }
    Ok(count)
}

/// Pure logic (no DB) — returns findings for the given resource list.
pub fn collect_label_findings(resources: &[K8sResource]) -> Vec<Finding> {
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

    // Group services by (namespace, normalized_selector)
    // Key: (namespace, selector_key) where selector_key is sorted "k=v,k=v"
    let mut groups: HashMap<(String, String), Vec<String>> = HashMap::new();

    for svc in &services {
        let spec = match &svc.spec {
            Some(s) => s,
            None => continue,
        };
        if spec.selector.is_empty() {
            continue;
        }
        let namespace = svc
            .metadata
            .namespace
            .as_deref()
            .unwrap_or("default")
            .to_string();
        let name = svc
            .metadata
            .name
            .as_deref()
            .unwrap_or("unknown")
            .to_string();
        let selector_key = normalize_selector(&spec.selector);
        groups
            .entry((namespace, selector_key))
            .or_default()
            .push(name);
    }

    let mut findings = Vec::new();
    for ((namespace, selector_key), svc_names) in &groups {
        if svc_names.len() < 2 {
            continue;
        }
        findings.push(Finding {
            source: "label-collision".to_string(),
            severity: "HIGH".to_string(),
            resource_kind: Some("Service".to_string()),
            resource_name: Some(svc_names.join(",")),
            namespace: Some(namespace.clone()),
            rule_id: Some("LABEL-001".to_string()),
            title: format!(
                "Services [{}] in namespace '{}' share identical selector '{}' — traffic spoofing risk",
                svc_names.join(", "),
                namespace,
                selector_key
            ),
            detail: Some(serde_json::json!({
                "services": svc_names,
                "selector": selector_key,
            })),
            risk_score: None,
            source_file: None,
            doc_index: None,
        });
    }

    findings
}

/// Normalize a label selector to a deterministic string: "k1=v1,k2=v2" (sorted by key).
fn normalize_selector(labels: &std::collections::HashMap<String, String>) -> String {
    let mut pairs: Vec<String> = labels
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect();
    pairs.sort();
    pairs.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::parse_yaml_str;

    /// LABEL-T01: svc-a / svc-b 同一 selector=app:nginx → LABEL-001 HIGH
    #[test]
    fn label_t01_collision_detected() {
        let yaml = r#"
apiVersion: v1
kind: Service
metadata:
  name: svc-a
  namespace: default
spec:
  selector:
    app: nginx
  ports:
  - port: 80
---
apiVersion: v1
kind: Service
metadata:
  name: svc-b
  namespace: default
spec:
  selector:
    app: nginx
  ports:
  - port: 80
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_label_findings(&resources);
        assert_eq!(findings.len(), 1, "Expected 1 collision finding");
        assert_eq!(findings[0].rule_id.as_deref(), Some("LABEL-001"));
        assert_eq!(findings[0].severity, "HIGH");
    }

    /// LABEL-T02: svc-a=app:nginx, svc-b=app:redis → no finding
    #[test]
    fn label_t02_no_collision() {
        let yaml = r#"
apiVersion: v1
kind: Service
metadata:
  name: svc-a
  namespace: default
spec:
  selector:
    app: nginx
  ports:
  - port: 80
---
apiVersion: v1
kind: Service
metadata:
  name: svc-b
  namespace: default
spec:
  selector:
    app: redis
  ports:
  - port: 6379
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_label_findings(&resources);
        assert!(findings.is_empty(), "Expected no findings for different selectors");
    }

    /// LABEL-T03: 異なる namespace に同一 selector → no finding
    #[test]
    fn label_t03_different_namespace_no_collision() {
        let yaml = r#"
apiVersion: v1
kind: Service
metadata:
  name: svc-a
  namespace: ns-a
spec:
  selector:
    app: nginx
  ports:
  - port: 80
---
apiVersion: v1
kind: Service
metadata:
  name: svc-b
  namespace: ns-b
spec:
  selector:
    app: nginx
  ports:
  - port: 80
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_label_findings(&resources);
        assert!(
            findings.is_empty(),
            "Expected no findings for services in different namespaces"
        );
    }

    /// LABEL-T04: 3 Services 同一 selector → 1 finding (グループを 1 finding にまとめる)
    #[test]
    fn label_t04_three_services_one_finding() {
        let yaml = r#"
apiVersion: v1
kind: Service
metadata:
  name: svc-a
  namespace: default
spec:
  selector:
    app: nginx
  ports:
  - port: 80
---
apiVersion: v1
kind: Service
metadata:
  name: svc-b
  namespace: default
spec:
  selector:
    app: nginx
  ports:
  - port: 80
---
apiVersion: v1
kind: Service
metadata:
  name: svc-c
  namespace: default
spec:
  selector:
    app: nginx
  ports:
  - port: 80
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_label_findings(&resources);
        assert_eq!(findings.len(), 1, "Expected 1 finding even for 3 colliding services");
    }
}
