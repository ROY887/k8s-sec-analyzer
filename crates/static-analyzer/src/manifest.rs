use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Kubernetes resource kinds handled by the analyzer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum K8sResource {
    Pod(PodResource),
    Deployment(DeploymentResource),
    DaemonSet(DaemonSetResource),
    StatefulSet(StatefulSetResource),
    Service(ServiceResource),
    NetworkPolicy(NetworkPolicyResource),
    ClusterRole(ClusterRoleResource),
    Role(RoleResource),
    ClusterRoleBinding(ClusterRoleBindingResource),
    RoleBinding(RoleBindingResource),
    ServiceAccount(ServiceAccountResource),
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ObjectMeta {
    pub name: Option<String>,
    pub namespace: Option<String>,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub annotations: HashMap<String, String>,
}


// 
pub trait PodLike {
    fn metadata(&self) -> &ObjectMeta;
    fn pod_spec(&self) -> Option<&PodSpec>;
    fn pod_template_spec(&self) -> Option<&PodSpec> {
        None
    }
    fn effective_spec(&self) -> Option<&PodSpec> {
        self.pod_spec().or_else(|| self.pod_template_spec())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PodSpec {
    #[serde(default)]
    pub containers: Vec<Container>,
    #[serde(rename = "initContainers", default)]
    pub init_containers: Vec<Container>,
    #[serde(rename = "hostPID", default)]
    pub host_pid: bool,
    #[serde(rename = "hostNetwork", default)]
    pub host_network: bool,
    #[serde(rename = "serviceAccountName")]
    pub service_account_name: Option<String>,
    #[serde(rename = "securityContext")]
    pub security_context: Option<PodSecurityContext>,
    #[serde(default)]
    pub volumes: Vec<Volume>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Container {
    pub name: String,
    #[serde(default)]
    pub ports: Vec<ContainerPort>,
    #[serde(default)]
    pub env: Vec<EnvVar>,
    #[serde(rename = "securityContext")]
    pub security_context: Option<ContainerSecurityContext>,
    pub image: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContainerPort {
    #[serde(rename = "containerPort")]
    pub container_port: u16,
    pub protocol: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnvVar {
    pub name: String,
    pub value: Option<String>,
    #[serde(rename = "valueFrom")]
    pub value_from: Option<EnvVarSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnvVarSource {
    #[serde(rename = "secretKeyRef")]
    pub secret_key_ref: Option<SecretKeySelector>,
    #[serde(rename = "configMapKeyRef")]
    pub config_map_key_ref: Option<ConfigMapKeySelector>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecretKeySelector {
    pub name: String,
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConfigMapKeySelector {
    pub name: String,
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContainerSecurityContext {
    pub privileged: Option<bool>,
    #[serde(rename = "allowPrivilegeEscalation")]
    pub allow_privilege_escalation: Option<bool>,
    #[serde(rename = "runAsNonRoot")]
    pub run_as_non_root: Option<bool>,
    #[serde(rename = "runAsUser")]
    pub run_as_user: Option<i64>,
    #[serde(rename = "readOnlyRootFilesystem")]
    pub read_only_root_filesystem: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PodSecurityContext {
    #[serde(rename = "runAsNonRoot")]
    pub run_as_non_root: Option<bool>,
    #[serde(rename = "runAsUser")]
    pub run_as_user: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Volume {
    pub name: String,
    #[serde(rename = "hostPath")]
    pub host_path: Option<HostPathVolume>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostPathVolume {
    pub path: String,
}

// ── Pod ──────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PodResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    pub spec: Option<PodSpec>,
}

impl PodLike for PodResource {
    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }
    fn pod_spec(&self) -> Option<&PodSpec> {
        self.spec.as_ref()
    }
}

// ── Deployment / DaemonSet / StatefulSet ─────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PodTemplateSpec {
    pub metadata: Option<ObjectMeta>,
    pub spec: Option<PodSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkloadSpec {
    pub template: Option<PodTemplateSpec>,
    pub selector: Option<LabelSelector>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeploymentResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    pub spec: Option<WorkloadSpec>,
}

impl PodLike for DeploymentResource {
    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }
    fn pod_spec(&self) -> Option<&PodSpec> {
        None
    }
    fn pod_template_spec(&self) -> Option<&PodSpec> {
        self.spec
            .as_ref()
            .and_then(|s| s.template.as_ref())
            .and_then(|t| t.spec.as_ref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DaemonSetResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    pub spec: Option<WorkloadSpec>,
}

impl PodLike for DaemonSetResource {
    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }
    fn pod_spec(&self) -> Option<&PodSpec> {
        None
    }
    fn pod_template_spec(&self) -> Option<&PodSpec> {
        self.spec
            .as_ref()
            .and_then(|s| s.template.as_ref())
            .and_then(|t| t.spec.as_ref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StatefulSetResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    pub spec: Option<WorkloadSpec>,
}

impl PodLike for StatefulSetResource {
    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }
    fn pod_spec(&self) -> Option<&PodSpec> {
        None
    }
    fn pod_template_spec(&self) -> Option<&PodSpec> {
        self.spec
            .as_ref()
            .and_then(|s| s.template.as_ref())
            .and_then(|t| t.spec.as_ref())
    }
}

// ── Service ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    pub spec: Option<ServiceSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceSpec {
    #[serde(rename = "type")]
    pub service_type: Option<String>,
    #[serde(default)]
    pub selector: HashMap<String, String>,
    #[serde(default)]
    pub ports: Vec<ServicePort>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServicePort {
    pub port: Option<u16>,
    #[serde(rename = "targetPort")]
    pub target_port: Option<serde_yaml::Value>,
    #[serde(rename = "nodePort")]
    pub node_port: Option<u16>,
    pub protocol: Option<String>,
    pub name: Option<String>,
}

// ── NetworkPolicy ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkPolicyResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    pub spec: Option<NetworkPolicySpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkPolicySpec {
    #[serde(rename = "podSelector")]
    pub pod_selector: Option<LabelSelector>,
    #[serde(default)]
    pub ingress: Vec<NetworkPolicyIngressRule>,
    #[serde(default)]
    pub egress: Vec<NetworkPolicyEgressRule>,
    #[serde(rename = "policyTypes", default)]
    pub policy_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkPolicyIngressRule {
    #[serde(default)]
    pub from: Vec<NetworkPolicyPeer>,
    #[serde(default)]
    pub ports: Vec<NetworkPolicyPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkPolicyEgressRule {
    #[serde(default)]
    pub to: Vec<NetworkPolicyPeer>,
    #[serde(default)]
    pub ports: Vec<NetworkPolicyPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkPolicyPeer {
    #[serde(rename = "podSelector")]
    pub pod_selector: Option<LabelSelector>,
    #[serde(rename = "namespaceSelector")]
    pub namespace_selector: Option<LabelSelector>,
    #[serde(rename = "ipBlock")]
    pub ip_block: Option<IpBlock>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkPolicyPort {
    pub port: Option<serde_yaml::Value>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IpBlock {
    pub cidr: String,
    #[serde(default)]
    pub except: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LabelSelector {
    #[serde(rename = "matchLabels", default)]
    pub match_labels: HashMap<String, String>,
    #[serde(rename = "matchExpressions", default)]
    pub match_expressions: Vec<serde_yaml::Value>,
}

// ── RBAC ──────────────────────────────────────────────────────────────────────

pub trait RbacResource {
    fn metadata(&self) -> &ObjectMeta;
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyRule {
    #[serde(rename = "apiGroups", default)]
    pub api_groups: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub verbs: Vec<String>,
    #[serde(rename = "resourceNames", default)]
    pub resource_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClusterRoleResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl RbacResource for ClusterRoleResource {
    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoleResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl RbacResource for RoleResource {
    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Subject {
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    #[serde(rename = "apiGroup")]
    pub api_group: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoleRef {
    pub kind: String,
    pub name: String,
    #[serde(rename = "apiGroup")]
    pub api_group: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClusterRoleBindingResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub subjects: Vec<Subject>,
    #[serde(rename = "roleRef")]
    pub role_ref: Option<RoleRef>,
}

impl RbacResource for ClusterRoleBindingResource {
    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoleBindingResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub subjects: Vec<Subject>,
    #[serde(rename = "roleRef")]
    pub role_ref: Option<RoleRef>,
}

impl RbacResource for RoleBindingResource {
    fn metadata(&self) -> &ObjectMeta {
        &self.metadata
    }
}

// ── ServiceAccount ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceAccountResource {
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
    pub metadata: ObjectMeta,
}

/// Parse all `*.yaml` / `*.yml` files under `dir` recursively.
pub fn load_manifests_from_dir(dir: &Path) -> Result<Vec<K8sResource>> {
    let mut resources = Vec::new();
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yaml" && ext != "yml" {
            continue;
        }
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        let parsed = parse_yaml_str(&content)
            .with_context(|| format!("Failed to parse {}", path.display()))?;
        resources.extend(parsed);
    }
    Ok(resources)
}

/// A parsed resource together with its file provenance (source file + document index).
#[derive(Debug, Clone)]
pub struct LoadedResource {
    pub resource: K8sResource,
    pub source_file: PathBuf,
    pub doc_index: usize,
}

/// Origin key = (kind, namespace, name) → (source_file, doc_index).
/// Used to attach provenance to findings so fixes can be written back to the right file.
pub type OriginIndex = HashMap<(String, String, String), (String, i32)>;

/// Parse all `*.yaml` / `*.yml` files under `dir` recursively, retaining provenance.
pub fn load_manifests_with_origin(dir: &Path) -> Result<Vec<LoadedResource>> {
    let mut loaded = Vec::new();
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yaml" && ext != "yml" {
            continue;
        }
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        let parsed = parse_yaml_str(&content)
            .with_context(|| format!("Failed to parse {}", path.display()))?;
        for (doc_index, resource) in parsed.into_iter().enumerate() {
            loaded.push(LoadedResource {
                resource,
                source_file: path.to_path_buf(),
                doc_index,
            });
        }
    }
    Ok(loaded)
}

/// Build an origin index from loaded resources. Resources without a name are skipped.
pub fn build_origin_index(loaded: &[LoadedResource]) -> OriginIndex {
    let mut idx = OriginIndex::new();
    for lr in loaded {
        if let (Some(kind), name) = (resource_kind_str(&lr.resource), resource_name_opt(&lr.resource)) {
            if let Some(name) = name {
                let ns = resource_namespace_opt(&lr.resource).unwrap_or_default();
                idx.insert(
                    (kind.to_string(), ns, name),
                    (lr.source_file.to_string_lossy().to_string(), lr.doc_index as i32),
                );
            }
        }
    }
    idx
}

/// The `kind` string for a resource, or None for Unknown.
pub fn resource_kind_str(r: &K8sResource) -> Option<&'static str> {
    Some(match r {
        K8sResource::Pod(_) => "Pod",
        K8sResource::Deployment(_) => "Deployment",
        K8sResource::DaemonSet(_) => "DaemonSet",
        K8sResource::StatefulSet(_) => "StatefulSet",
        K8sResource::Service(_) => "Service",
        K8sResource::NetworkPolicy(_) => "NetworkPolicy",
        K8sResource::ClusterRole(_) => "ClusterRole",
        K8sResource::Role(_) => "Role",
        K8sResource::ClusterRoleBinding(_) => "ClusterRoleBinding",
        K8sResource::RoleBinding(_) => "RoleBinding",
        K8sResource::ServiceAccount(_) => "ServiceAccount",
        K8sResource::Unknown => return None,
    })
}

/// そのリソースが生成する Pod に付与されるラベル。
///
/// Pod は `metadata.labels`、ワークロード（Deployment / DaemonSet / StatefulSet）は
/// `spec.template.metadata.labels` が実際の Pod のラベルになる。
/// NetworkPolicy の `podSelector` との突合に使う。
pub fn pod_labels(r: &K8sResource) -> Option<HashMap<String, String>> {
    match r {
        K8sResource::Pod(x) => Some(x.metadata.labels.clone()),
        K8sResource::Deployment(x) => workload_template_labels(x.spec.as_ref()),
        K8sResource::DaemonSet(x) => workload_template_labels(x.spec.as_ref()),
        K8sResource::StatefulSet(x) => workload_template_labels(x.spec.as_ref()),
        _ => None,
    }
}

fn workload_template_labels(spec: Option<&WorkloadSpec>) -> Option<HashMap<String, String>> {
    Some(
        spec.and_then(|s| s.template.as_ref())
            .and_then(|t| t.metadata.as_ref())
            .map(|m| m.labels.clone())
            .unwrap_or_default(),
    )
}

pub fn resource_name_opt(r: &K8sResource) -> Option<String> {
    let meta = match r {
        K8sResource::Pod(x) => &x.metadata,
        K8sResource::Deployment(x) => &x.metadata,
        K8sResource::DaemonSet(x) => &x.metadata,
        K8sResource::StatefulSet(x) => &x.metadata,
        K8sResource::Service(x) => &x.metadata,
        K8sResource::NetworkPolicy(x) => &x.metadata,
        K8sResource::ClusterRole(x) => &x.metadata,
        K8sResource::Role(x) => &x.metadata,
        K8sResource::ClusterRoleBinding(x) => &x.metadata,
        K8sResource::RoleBinding(x) => &x.metadata,
        K8sResource::ServiceAccount(x) => &x.metadata,
        K8sResource::Unknown => return None,
    };
    meta.name.clone()
}

pub fn resource_namespace_opt(r: &K8sResource) -> Option<String> {
    let meta = match r {
        K8sResource::Pod(x) => &x.metadata,
        K8sResource::Deployment(x) => &x.metadata,
        K8sResource::DaemonSet(x) => &x.metadata,
        K8sResource::StatefulSet(x) => &x.metadata,
        K8sResource::Service(x) => &x.metadata,
        K8sResource::NetworkPolicy(x) => &x.metadata,
        K8sResource::ClusterRole(x) => &x.metadata,
        K8sResource::Role(x) => &x.metadata,
        K8sResource::ClusterRoleBinding(x) => &x.metadata,
        K8sResource::RoleBinding(x) => &x.metadata,
        K8sResource::ServiceAccount(x) => &x.metadata,
        K8sResource::Unknown => return None,
    };
    meta.namespace.clone()
}

/// Convenience: extract just the resources (dropping provenance).
pub fn resources_only(loaded: &[LoadedResource]) -> Vec<K8sResource> {
    loaded.iter().map(|lr| lr.resource.clone()).collect()
}

/// Pod 系リソース（Pod / Deployment / DaemonSet / StatefulSet）から、
/// コンテナ・initContainer のイメージ参照を一意に収集する（純粋関数・DB 非依存）。
/// イメージ脆弱性スキャン（`trivy image`）の対象列挙に使う。
pub fn collect_images(resources: &[K8sResource]) -> std::collections::BTreeSet<String> {
    let mut images = std::collections::BTreeSet::new();
    for r in resources {
        let spec = match r {
            K8sResource::Pod(x) => x.effective_spec(),
            K8sResource::Deployment(x) => x.effective_spec(),
            K8sResource::DaemonSet(x) => x.effective_spec(),
            K8sResource::StatefulSet(x) => x.effective_spec(),
            _ => None,
        };
        if let Some(spec) = spec {
            for c in spec.containers.iter().chain(spec.init_containers.iter()) {
                if let Some(img) = &c.image {
                    if !img.trim().is_empty() {
                        images.insert(img.clone());
                    }
                }
            }
        }
    }
    images
}

// YAML文字列をパースする（複数の --- ドキュメントが含まれている場合があります）
pub fn parse_yaml_str(content: &str) -> Result<Vec<K8sResource>> {
    let mut resources = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(content) {
        let value = serde_yaml::Value::deserialize(doc)?;
        let resource = parse_value(value)?;
        resources.push(resource);
    }
    Ok(resources)
}

fn parse_value(value: serde_yaml::Value) -> Result<K8sResource> {
    let kind = value
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let res = match kind.as_str() {
        "Pod" => {
            let r: PodResource = serde_yaml::from_value(value)?;
            K8sResource::Pod(r)
        }
        "Deployment" => {
            let r: DeploymentResource = serde_yaml::from_value(value)?;
            K8sResource::Deployment(r)
        }
        "DaemonSet" => {
            let r: DaemonSetResource = serde_yaml::from_value(value)?;
            K8sResource::DaemonSet(r)
        }
        "StatefulSet" => {
            let r: StatefulSetResource = serde_yaml::from_value(value)?;
            K8sResource::StatefulSet(r)
        }
        "Service" => {
            let r: ServiceResource = serde_yaml::from_value(value)?;
            K8sResource::Service(r)
        }
        "NetworkPolicy" => {
            let r: NetworkPolicyResource = serde_yaml::from_value(value)?;
            K8sResource::NetworkPolicy(r)
        }
        "ClusterRole" => {
            let r: ClusterRoleResource = serde_yaml::from_value(value)?;
            K8sResource::ClusterRole(r)
        }
        "Role" => {
            let r: RoleResource = serde_yaml::from_value(value)?;
            K8sResource::Role(r)
        }
        "ClusterRoleBinding" => {
            let r: ClusterRoleBindingResource = serde_yaml::from_value(value)?;
            K8sResource::ClusterRoleBinding(r)
        }
        "RoleBinding" => {
            let r: RoleBindingResource = serde_yaml::from_value(value)?;
            K8sResource::RoleBinding(r)
        }
        "ServiceAccount" => {
            let r: ServiceAccountResource = serde_yaml::from_value(value)?;
            K8sResource::ServiceAccount(r)
        }
        _ => K8sResource::Unknown,
    };
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_images_dedups_across_containers_and_init() {
        let yaml = r#"
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      initContainers:
        - name: init
          image: busybox:1.36
      containers:
        - name: app
          image: nginx:1.20
        - name: sidecar
          image: nginx:1.20
---
kind: Pod
metadata:
  name: p
spec:
  containers:
    - name: c
      image: redis:7
---
kind: Service
metadata:
  name: svc
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let images = collect_images(&resources);
        assert_eq!(images.len(), 3);
        assert!(images.contains("nginx:1.20"));
        assert!(images.contains("busybox:1.36"));
        assert!(images.contains("redis:7"));
    }
}
