use std::collections::HashMap;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub(super) struct Container {
    #[serde(default, rename = "Id")]
    pub(super) id: String,
    #[serde(default, rename = "Names")]
    pub(super) names: Vec<String>,
    #[serde(default, rename = "Labels")]
    pub(super) labels: HashMap<String, String>,
    #[serde(default, rename = "State")]
    pub(super) state: String,
    #[serde(default, rename = "NetworkSettings")]
    pub(super) network_settings: NetworkSettings,
    #[serde(default, rename = "Ports")]
    pub(super) ports: Vec<ContainerPort>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct ContainerPort {
    pub(super) private_port: u16,
    #[serde(rename = "Type")]
    pub(super) protocol: String,
}

impl Container {
    pub(super) fn name(&self) -> &str {
        self.names
            .first()
            .map(|name| name.trim_start_matches('/'))
            .unwrap_or(&self.id)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct NetworkSettings {
    #[serde(default, rename = "Networks")]
    pub(super) networks: HashMap<String, Network>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct Network {
    #[serde(default, rename = "IPAddress")]
    pub(super) ip_address: String,
    #[serde(default, rename = "GlobalIPv6Address")]
    pub(super) global_ipv6_address: String,
}
