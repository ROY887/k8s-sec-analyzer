use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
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

// ── PodLike ──────────────────────────────────────────────────────────────────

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

/// Parse a YAML string (may contain multiple `---` documents).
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
