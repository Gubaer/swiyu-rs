use std::time::Duration;

use super::RegistryError;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn default_http_client(user_agent: &str) -> Result<reqwest::Client, RegistryError> {
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .https_only(true)
        .user_agent(user_agent)
        .build()
        .map_err(RegistryError::Transport)
}
