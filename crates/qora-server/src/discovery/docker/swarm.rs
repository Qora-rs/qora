use std::collections::HashMap;

use qora_core::config::{parse_bool, DockerConfig};
use serde::Deserialize;

use super::container::{Container, Network, NetworkSettings};
use super::labels::collect_routes;
use super::{DockerClient, DockerError, DockerRoutes};

impl DockerClient {
    pub(super) fn list_swarm_routes(
        &self,
        cfg: &DockerConfig,
    ) -> Result<DockerRoutes, DockerError> {
        let services: Vec<SwarmService> = serde_json::from_slice(&self.get("/services")?)?;
        let tasks: Vec<SwarmTask> = serde_json::from_slice(&self.get("/tasks")?)?;
        let networks: Vec<SwarmNetwork> = serde_json::from_slice(&self.get("/networks")?)?;
        let networks: HashMap<_, _> = networks
            .into_iter()
            .map(|network| (network.id, network.name))
            .collect();
        let mut tasks_by_service: HashMap<_, Vec<_>> = HashMap::new();
        for task in tasks {
            if task.desired_state == "running" && task.status.state == "running" {
                tasks_by_service
                    .entry(task.service_id.clone())
                    .or_default()
                    .push(task);
            }
        }
        let mut containers = Vec::new();
        for service in services {
            let mut labels = service.spec.labels;
            let prefix = cfg.label_prefix.trim_matches('.');
            if !labels.keys().any(|key| {
                key.strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.starts_with('.'))
            }) {
                continue;
            }
            labels
                .entry(format!("{prefix}.backend"))
                .or_insert_with(|| format!("swarm:{}", service.id));
            if labels
                .get(&format!("{prefix}.swarm_vip"))
                .is_some_and(|value| parse_bool(value))
            {
                containers.push(swarm_container(
                    service.id,
                    service.spec.name,
                    labels,
                    service
                        .endpoint
                        .virtual_ips
                        .into_iter()
                        .filter_map(|vip| network_address(&networks, &vip.network_id, [vip.addr])),
                ));
                continue;
            }
            for task in tasks_by_service.remove(&service.id).unwrap_or_default() {
                containers.push(swarm_container(
                    task.id,
                    service.spec.name.clone(),
                    labels.clone(),
                    task.networks_attachments
                        .into_iter()
                        .filter_map(|attachment| {
                            network_address(&networks, &attachment.network.id, attachment.addresses)
                        }),
                ));
            }
        }
        Ok(collect_routes(&containers, cfg))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmService {
    #[serde(rename = "ID")]
    id: String,
    spec: SwarmSpec,
    #[serde(default)]
    endpoint: SwarmEndpoint,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmSpec {
    name: String,
    #[serde(default)]
    labels: HashMap<String, String>,
}

#[derive(Default, Deserialize)]
struct SwarmEndpoint {
    #[serde(default, rename = "VirtualIPs")]
    virtual_ips: Vec<SwarmVip>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmVip {
    #[serde(rename = "NetworkID")]
    network_id: String,
    addr: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmTask {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "ServiceID")]
    service_id: String,
    desired_state: String,
    status: SwarmStatus,
    #[serde(default)]
    networks_attachments: Vec<SwarmAttachment>,
}

#[derive(Deserialize)]
struct SwarmStatus {
    #[serde(rename = "State")]
    state: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmAttachment {
    network: SwarmNetwork,
    #[serde(default)]
    addresses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmNetwork {
    #[serde(rename = "ID", alias = "Id")]
    id: String,
    #[serde(default)]
    name: String,
}

fn network_address(
    networks: &HashMap<String, String>,
    id: &str,
    addresses: impl IntoIterator<Item = String>,
) -> Option<(String, Network)> {
    let mut network = Network::default();
    for address in addresses {
        let address = address.split('/').next().unwrap_or_default();
        match address.parse::<std::net::IpAddr>().ok()? {
            std::net::IpAddr::V4(_) => network.ip_address = address.into(),
            std::net::IpAddr::V6(_) => network.global_ipv6_address = address.into(),
        }
    }
    Some((networks.get(id)?.clone(), network))
}

fn swarm_container(
    id: String,
    name: String,
    labels: HashMap<String, String>,
    networks: impl IntoIterator<Item = (String, Network)>,
) -> Container {
    Container {
        id,
        names: vec![name],
        labels,
        state: "running".into(),
        network_settings: NetworkSettings {
            networks: networks.into_iter().collect(),
        },
        ports: Vec::new(),
    }
}
