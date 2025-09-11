pub struct JsonRPCClient {
    url: String,
    client: reqwest::Client,
}

#[derive(serde::Serialize)]
pub struct ServerInfoRequest {
    method: String,
    params: Vec<serde_json::Value>,
}

#[derive(serde::Deserialize, Debug)]
pub struct ServerInfoResponse {
    pub result: ServerInfoResult,
}

#[derive(serde::Deserialize, Debug)]
pub struct ServerInfoResult {
    pub info: ServerInfo,
}

#[derive(serde::Deserialize, Debug)]
pub struct ServerInfo {
    pub network_id: u32,
    pub validated_ledger: ValidatedLedger,
}

#[derive(serde::Deserialize, Debug)]
pub struct ValidatedLedger {
    pub seq: u64,
    pub hash: String,
}
#[derive(serde::Serialize, Debug)]
pub struct Token {
    pub currency: String,
    pub issuer: String,
    pub value: String,
}

impl JsonRPCClient {
    pub fn new(url: &str) -> Self {
        JsonRPCClient {
            url: url.to_string(),
            client: reqwest::Client::new(),
        }
    }

    pub async fn get_info(&self) -> anyhow::Result<ServerInfoResponse> {
        let res = self
            .client
            .post(&self.url)
            .json(&ServerInfoRequest {
                method: "server_info".to_string(),
                params: vec![serde_json::json!({})],
            })
            .send()
            .await?;

        let response: ServerInfoResponse = res.json().await?;

        Ok(response)
    }

    pub fn send_xrp(&self, xrp: &str) -> String {
        let xrp = xrp.parse::<f64>().expect("Invalid XRP amount");
        let drops = (xrp * 1_000_000.0) as u64;

        drops.to_string()
    }

    pub fn send_token(&self, currency: &str, issuer: &str, value: &str) -> Token {
        Token {
            currency: currency.to_string(),
            issuer: issuer.to_string(),
            value: value.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn validate_info() {
        let url = "https://s.altnet.rippletest.net:51234/";
        let result = JsonRPCClient::new(url)
            .get_info()
            .await
            .expect("Failed to get info");
        assert_eq!(result.result.info.network_id, 1);
        assert!(result.result.info.validated_ledger.seq > 0);
    }

    #[tokio::test]
    async fn validate_send_xrp() {
        let url = "https://s.altnet.rippletest.net:51234/";
        let client = JsonRPCClient::new(url);
        let drops = client.send_xrp("10.5");
        assert_eq!(drops, "10500000");
    }

    #[tokio::test]
    async fn validate_send_token() {
        let url = "https://s.altnet.rippletest.net:51234/";
        let client = JsonRPCClient::new(url);
        let token = client.send_token("USD", "rEXAMPLEISSUERADDRESS", "100");
        assert_eq!(token.currency, "USD");
        assert_eq!(token.issuer, "rEXAMPLEISSUERADDRESS");
        assert_eq!(token.value, "100");
    }
}
