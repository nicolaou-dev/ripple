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
pub struct AccountInfoRequest {
    method: String,
    params: Vec<AccountInfoParams>,
}

#[derive(serde::Serialize, Debug)]
pub struct AccountInfoParams {
    account: String,
    ledger_index: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct AccountInfoResponse {
    pub result: AccountInfoResult,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct AccountInfoResult {
    pub account_data: AccountData,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct AccountData {
    #[serde(rename = "Account")]
    pub account: String,
    #[serde(rename = "Balance")]
    pub balance: String,
    #[serde(rename = "Sequence")]
    pub sequence: u32,
}

#[derive(serde::Serialize, PartialEq, Debug)]
pub struct Token {
    pub currency: String,
    pub issuer: String,
    pub value: String,
}

#[derive(serde::Serialize, Debug)]
pub struct Payment {
    #[serde(rename = "TransactionType")]
    transaction_type: String,
    #[serde(rename = "Account")]
    account: String,
    #[serde(rename = "Destination")]
    destination: String,
    #[serde(rename = "DeliverMax")]
    deliver_max: Amount,
    #[serde(rename = "Fee")]
    fee: String,
    #[serde(rename = "Flags")]
    sequence: u32,
}

#[derive(serde::Serialize, PartialEq, Debug)]
pub enum Amount {
    XRP(String),
    Token(Token),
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

    pub async fn get_account_info(&self, account: &str) -> anyhow::Result<AccountInfoResponse> {
        let res = self
            .client
            .post(&self.url)
            .json(&AccountInfoRequest {
                method: "account_info".to_string(),
                params: vec![AccountInfoParams {
                    account: account.to_string(),
                    ledger_index: "validated".to_string(),
                }],
            })
            .send()
            .await?;

        let response: AccountInfoResponse = res.json().await?;

        Ok(response)
    }

    pub async fn send_xrp(
        &self,
        xrp: &str,
        sender: &str,
        destination: &str,
    ) -> anyhow::Result<Payment> {
        let xrp = xrp.parse::<f64>().expect("Invalid XRP amount");
        let drops = (xrp * 1_000_000.0) as u64;

        let account = self.get_account_info(sender).await?;

        Ok(Payment {
            transaction_type: "Payment".to_string(),
            account: sender.to_string(),
            destination: destination.to_string(),
            deliver_max: Amount::XRP(drops.to_string()),
            fee: "12".to_string(),
            sequence: account.result.account_data.sequence,
        })
    }

    pub async fn send_token(
        &self,
        token: Token,
        sender: &str,
        destination: &str,
    ) -> anyhow::Result<Payment> {
        let account = self.get_account_info(sender).await?;

        Ok(Payment {
            transaction_type: "Payment".to_string(),
            account: sender.to_string(),
            destination: destination.to_string(),
            deliver_max: Amount::Token(token),
            fee: "12".to_string(),
            sequence: account.result.account_data.sequence,
        })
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
        let drops = client
            .send_xrp(
                "10.5",
                "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
            )
            .await
            .expect("Failed to create payment");
        assert_eq!(drops.deliver_max, Amount::XRP("10500000".to_string()));
    }

    #[tokio::test]
    async fn validate_send_token() {
        let url = "https://s.altnet.rippletest.net:51234/";
        let client = JsonRPCClient::new(url);
        let token = client
            .send_token(
                Token {
                    currency: "USD".to_string(),
                    issuer: "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe".to_string(),
                    value: "100".to_string(),
                },
                "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
            )
            .await
            .expect("Failed to create token payment");

        assert_eq!(
            token.deliver_max,
            Amount::Token(Token {
                currency: "USD".to_string(),
                issuer: "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe".to_string(),
                value: "100".to_string(),
            })
        );
    }

    #[tokio::test]
    async fn validate_account_info() {
        let url = "https://s.altnet.rippletest.net:51234/";
        let account = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let result = JsonRPCClient::new(url)
            .get_account_info(account)
            .await
            .expect("Failed to get account info");
        assert_eq!(result.result.account_data.account, account);
        assert!(result.result.account_data.balance.parse::<f64>().unwrap() > 0.0);
    }
}
