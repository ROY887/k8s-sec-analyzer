/// [自前] RBAC 危険権限パターンの検知。
///
/// バインディング1件ごとに `roleRef` を1ホップだけ解決し（RoleBinding / ClusterRoleBinding →
/// Role / ClusterRole）、参照先の `rules[]` を危険パターンと照合する。
/// 検知するのはワイルドカード動詞（RBAC-001）・`system:masters` へのバインド（RBAC-002）・
/// `escalate` / `bind` 動詞（RBAC-003）・secrets の読み取り権限（RBAC-004）。
///
/// 注意: これは**1ホップの照合**であり、`bind` で取得した権限からさらに別のロールへ到達する
/// といった**多段の権限昇格経路（推移閉包）は追跡していない**。多段検出は今後の課題。
use crate::db::{insert_finding, Finding};
use crate::manifest::{
    ClusterRoleBindingResource, ClusterRoleResource, K8sResource, PolicyRule, RoleBindingResource,
    RoleResource,
};
use anyhow::Result;
use sqlx::PgPool;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct RbacFinding {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub subject_name: String,
    pub subject_kind: String,
    pub role_name: String,
    pub description: String,
    pub namespace: Option<String>,
}

/// Scan resources for RBAC escalation paths and insert findings.
pub async fn scan_rbac(
    resources: &[K8sResource],
    origins: &crate::manifest::OriginIndex,
    pool: &PgPool,
) -> Result<usize> {
    let findings = collect_rbac_findings(resources);
    let mut count = 0usize;
    for rf in &findings {
        let mut f = Finding {
            source: "rbac-graph".to_string(),
            severity: rf.severity.to_string(),
            resource_kind: Some("ClusterRole".to_string()),
            resource_name: Some(rf.role_name.clone()),
            namespace: rf.namespace.clone(),
            rule_id: Some(rf.rule_id.to_string()),
            title: rf.description.clone(),
            detail: Some(serde_json::json!({
                "subject_name": rf.subject_name,
                "subject_kind": rf.subject_kind,
                "role_name": rf.role_name,
            })),
            risk_score: None,
            source_file: None,
            doc_index: None,
        };
        f.attach_origin(origins);
        insert_finding(pool, &f).await?;
        count += 1;
    }
    Ok(count)
}

/// Pure logic (no DB) — returns RBAC findings for the given resource list.
pub fn collect_rbac_findings(resources: &[K8sResource]) -> Vec<RbacFinding> {
    // Collect roles
    let cluster_roles: HashMap<String, &ClusterRoleResource> = resources
        .iter()
        .filter_map(|r| {
            if let K8sResource::ClusterRole(cr) = r {
                cr.metadata.name.as_ref().map(|n| (n.clone(), cr))
            } else {
                None
            }
        })
        .collect();

    let roles: HashMap<(String, String), &RoleResource> = resources
        .iter()
        .filter_map(|r| {
            if let K8sResource::Role(role) = r {
                let name = role.metadata.name.clone()?;
                let ns = role.metadata.namespace.clone().unwrap_or_default();
                Some(((ns, name), role))
            } else {
                None
            }
        })
        .collect();

    let mut findings = Vec::new();

    // Process ClusterRoleBindings
    for resource in resources {
        match resource {
            K8sResource::ClusterRoleBinding(crb) => {
                process_binding(crb, &cluster_roles, &roles, None, &mut findings);
            }
            K8sResource::RoleBinding(rb) => {
                let ns = rb.metadata.namespace.clone();
                process_role_binding(rb, &cluster_roles, &roles, ns, &mut findings);
            }
            _ => {}
        }
    }

    findings
}

fn process_binding(
    crb: &ClusterRoleBindingResource,
    cluster_roles: &HashMap<String, &ClusterRoleResource>,
    roles: &HashMap<(String, String), &RoleResource>,
    namespace: Option<String>,
    findings: &mut Vec<RbacFinding>,
) {
    let role_ref = match &crb.role_ref {
        Some(r) => r,
        None => return,
    };
    let role_name = &role_ref.name;

    let rules: &[PolicyRule] = if role_ref.kind == "ClusterRole" {
        cluster_roles
            .get(role_name)
            .map(|cr| cr.rules.as_slice())
            .unwrap_or(&[])
    } else {
        &[]
    };

    for subject in &crb.subjects {
        // RBAC-002: system:masters group
        if subject.kind == "Group" && subject.name == "system:masters" {
            findings.push(RbacFinding {
                rule_id: "RBAC-002",
                severity: "CRITICAL",
                subject_name: subject.name.clone(),
                subject_kind: subject.kind.clone(),
                role_name: role_name.clone(),
                description: format!(
                    "Subject '{}' is bound to system:masters group via '{}'",
                    subject.name, role_name
                ),
                namespace: namespace.clone(),
            });
        }

        analyze_rules(rules, subject, role_name, namespace.clone(), findings);
    }
}

fn process_role_binding(
    rb: &RoleBindingResource,
    cluster_roles: &HashMap<String, &ClusterRoleResource>,
    roles: &HashMap<(String, String), &RoleResource>,
    namespace: Option<String>,
    findings: &mut Vec<RbacFinding>,
) {
    let role_ref = match &rb.role_ref {
        Some(r) => r,
        None => return,
    };
    let role_name = &role_ref.name;
    let ns = namespace.clone().unwrap_or_default();

    let rules: &[PolicyRule] = if role_ref.kind == "ClusterRole" {
        cluster_roles
            .get(role_name)
            .map(|cr| cr.rules.as_slice())
            .unwrap_or(&[])
    } else {
        roles
            .get(&(ns.clone(), role_name.clone()))
            .map(|r| r.rules.as_slice())
            .unwrap_or(&[])
    };

    for subject in &rb.subjects {
        analyze_rules(rules, subject, role_name, namespace.clone(), findings);
    }
}

fn analyze_rules(
    rules: &[PolicyRule],
    subject: &crate::manifest::Subject,
    role_name: &str,
    namespace: Option<String>,
    findings: &mut Vec<RbacFinding>,
) {
    for rule in rules {
        let has_wildcard_verb = rule.verbs.iter().any(|v| v == "*");
        let has_escalate = rule.verbs.iter().any(|v| v == "escalate");
        let has_bind = rule.verbs.iter().any(|v| v == "bind");
        let has_secrets_get = rule.resources.iter().any(|r| r == "secrets" || r == "*")
            && rule
                .verbs
                .iter()
                .any(|v| v == "get" || v == "list" || v == "*");

        // RBAC-001: wildcard verb
        if has_wildcard_verb {
            findings.push(RbacFinding {
                rule_id: "RBAC-001",
                severity: "CRITICAL",
                subject_name: subject.name.clone(),
                subject_kind: subject.kind.clone(),
                role_name: role_name.to_string(),
                description: format!(
                    "Subject '{}' has wildcard verb '*' in role '{}' — full cluster access",
                    subject.name, role_name
                ),
                namespace: namespace.clone(),
            });
        }

        // RBAC-003: escalate or bind verb
        if has_escalate || has_bind {
            findings.push(RbacFinding {
                rule_id: "RBAC-003",
                severity: "HIGH",
                subject_name: subject.name.clone(),
                subject_kind: subject.kind.clone(),
                role_name: role_name.to_string(),
                description: format!(
                    "Subject '{}' has privilege escalation verb ({}) in role '{}'",
                    subject.name,
                    if has_escalate && has_bind {
                        "escalate,bind"
                    } else if has_escalate {
                        "escalate"
                    } else {
                        "bind"
                    },
                    role_name
                ),
                namespace: namespace.clone(),
            });
        }

        // RBAC-004: secrets get/list
        if has_secrets_get && !has_wildcard_verb {
            findings.push(RbacFinding {
                rule_id: "RBAC-004",
                severity: "HIGH",
                subject_name: subject.name.clone(),
                subject_kind: subject.kind.clone(),
                role_name: role_name.to_string(),
                description: format!(
                    "Subject '{}' can read secrets via role '{}' — credential exfiltration path",
                    subject.name, role_name
                ),
                namespace: namespace.clone(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::parse_yaml_str;

    /// RBAC-T01: system:masters group → RBAC-002 CRITICAL
    #[test]
    fn rbac_t01_system_masters() {
        let yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin-binding
subjects:
- kind: Group
  name: system:masters
  apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_rbac_findings(&resources);
        assert!(
            findings.iter().any(|f| f.rule_id == "RBAC-002"),
            "Expected RBAC-002 finding, got: {:?}",
            findings
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "RBAC-002" && f.severity == "CRITICAL"),
            "Expected CRITICAL severity"
        );
    }

    /// RBAC-T02: SA → RoleBinding → ClusterRole(verb:*) → RBAC-001 CRITICAL
    #[test]
    fn rbac_t02_wildcard_via_cluster_role() {
        let yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: superrole
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: sa-superrole
subjects:
- kind: ServiceAccount
  name: myapp-sa
  namespace: default
roleRef:
  kind: ClusterRole
  name: superrole
  apiGroup: rbac.authorization.k8s.io
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_rbac_findings(&resources);
        assert!(
            findings.iter().any(|f| f.rule_id == "RBAC-001"),
            "Expected RBAC-001 finding, got: {:?}",
            findings
        );
    }

    /// RBAC-T03: escalate verb → RBAC-003 HIGH
    #[test]
    fn rbac_t03_escalate_verb() {
        let yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: escalator
rules:
- apiGroups: ["rbac.authorization.k8s.io"]
  resources: ["clusterroles"]
  verbs: ["get", "list", "escalate"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: user-escalator
subjects:
- kind: User
  name: developer
  apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: escalator
  apiGroup: rbac.authorization.k8s.io
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_rbac_findings(&resources);
        assert!(
            findings.iter().any(|f| f.rule_id == "RBAC-003"),
            "Expected RBAC-003 finding for escalate verb, got: {:?}",
            findings
        );
    }

    /// RBAC-T04: minimal permissions (get/list/watch on pods) → no finding
    #[test]
    fn rbac_t04_minimal_permissions_no_finding() {
        let yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pod-reader
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: pod-reader-binding
subjects:
- kind: ServiceAccount
  name: monitoring-sa
  namespace: monitoring
roleRef:
  kind: ClusterRole
  name: pod-reader
  apiGroup: rbac.authorization.k8s.io
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_rbac_findings(&resources);
        assert!(
            findings.is_empty(),
            "Expected no findings for minimal permissions, got: {:?}",
            findings
        );
    }

    /// RBAC-T05: RoleBinding (namespace scoped) from ClusterRole → correctly scoped
    #[test]
    fn rbac_t05_rolebinding_namespace_scoped() {
        let yaml = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-reader
rules:
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: secret-reader-binding
  namespace: production
subjects:
- kind: ServiceAccount
  name: app-sa
  namespace: production
roleRef:
  kind: ClusterRole
  name: secret-reader
  apiGroup: rbac.authorization.k8s.io
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_rbac_findings(&resources);
        assert!(
            findings.iter().any(|f| f.rule_id == "RBAC-004"),
            "Expected RBAC-004 for secrets read access, got: {:?}",
            findings
        );
        // Verify namespace is correctly captured
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "RBAC-004" && f.namespace.as_deref() == Some("production")),
            "Expected namespace to be 'production'"
        );
    }
}
