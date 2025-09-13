use std::str::FromStr;

use ed25519_dalek::{SigningKey, ed25519::signature::SignerMut};
use rust_decimal::Decimal;
use sha2::{Digest, Sha512};

pub trait Serialize {
    fn serialize(&self) -> anyhow::Result<Vec<u8>>;
}

pub trait Signable {
    fn add_signature(self, signature: TxnSignature) -> Self;
}

trait XrplField {
    fn type_code() -> u8;
    fn field_code() -> u8;

    fn field_id() -> Vec<u8> {
        let type_code = Self::type_code();
        let field_code = Self::field_code();

        if type_code < 16 && field_code < 16 {
            vec![(type_code << 4) | field_code]
        } else if type_code < 16 && field_code >= 16 {
            vec![type_code << 4, field_code]
        } else if type_code >= 16 && field_code < 16 {
            vec![field_code, type_code]
        } else {
            vec![0, type_code, field_code]
        }
    }
}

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

#[derive(serde::Serialize, Debug)]
pub struct SubmitRequest {
    method: String,
    params: Vec<SubmitParams>,
}

#[derive(serde::Serialize, Debug)]
pub struct SubmitParams {
    tx_blob: String,
}

#[derive(serde::Deserialize, Debug)]
#[serde(untagged)]
pub enum SubmitResponse {
    Success { result: SubmitResult },
    Error(serde_json::Value),
}

#[derive(serde::Deserialize, Debug)]
pub struct SubmitResult {
    pub accepted: bool,
    pub engine_result: String,
    pub tx_json: serde_json::Value,
}

#[derive(serde::Serialize)]
pub struct TxRequest {
    method: String,
    params: Vec<TxParams>,
}

#[derive(serde::Serialize)]
pub struct TxParams {
    transaction: String,
    binary: bool,
}

#[derive(serde::Deserialize)]
pub struct TxResponse {
    pub result: serde_json::Value,
}

#[derive(serde::Serialize, PartialEq, Debug, Clone)]
pub struct Currency(String);

impl Serialize for Currency {
    // https://xrpl.org/docs/references/protocol/binary-format#currency-codes
    // This doesn't handle non standard format
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        let mut result = [0u8; 20];
        let currency_bytes = self.0.as_bytes();

        if currency_bytes.len() != 3 {
            return Err(anyhow::anyhow!("Currency must be exactly 3 characters"));
        }

        result[12..15].copy_from_slice(currency_bytes);

        Ok(result.to_vec())
    }
}

#[derive(serde::Serialize, Clone, Debug)]
pub struct Payment {
    #[serde(rename = "TransactionType")]
    transaction_type: TransactionType,
    #[serde(rename = "Account")]
    account: Account,
    #[serde(rename = "Destination")]
    destination: Destination,
    #[serde(rename = "Amount")]
    amount: Amount,
    #[serde(rename = "Fee")]
    fee: Fee,
    #[serde(rename = "Sequence")]
    sequence: Sequence,
    #[serde(rename = "SigningPubKey")]
    signing_pub_key: SigningPubKey,
    #[serde(rename = "TxnSignature", skip_serializing_if = "Option::is_none")]
    txn_signature: Option<TxnSignature>,
}

impl Signable for Payment {
    fn add_signature(mut self, signature: TxnSignature) -> Self {
        self.txn_signature = Some(signature);
        self
    }
}

impl Serialize for Payment {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        let mut fields = vec![
            (
                TransactionType::type_code(),
                TransactionType::field_code(),
                TransactionType::field_id(),
                self.transaction_type.serialize()?,
            ),
            (
                Account::type_code(),
                Account::field_code(),
                Account::field_id(),
                self.account.serialize_standalone()?,
            ),
            (
                Destination::type_code(),
                Destination::field_code(),
                Destination::field_id(),
                self.destination.serialize_standalone()?,
            ),
            (
                Sequence::type_code(),
                Sequence::field_code(),
                Sequence::field_id(),
                self.sequence.serialize()?,
            ),
            (
                Amount::type_code(),
                Amount::field_code(),
                Amount::field_id(),
                self.amount.serialize()?,
            ),
            (
                Fee::type_code(),
                Fee::field_code(),
                Fee::field_id(),
                self.fee.serialize()?,
            ),
            (
                SigningPubKey::type_code(),
                SigningPubKey::field_code(),
                SigningPubKey::field_id(),
                self.signing_pub_key.serialize()?,
            ),
        ];

        if let Some(ref signature) = self.txn_signature {
            fields.push((
                TxnSignature::type_code(),
                TxnSignature::field_code(),
                TxnSignature::field_id(),
                signature.serialize()?,
            ));
        }

        fields.sort_by_key(|(type_code, field_code, _, _)| (*type_code, *field_code));

        let mut result = Vec::new();
        for (_, _, field_id, field_data) in fields {
            result.extend(field_id);
            result.extend(field_data);
        }

        Ok(result)
    }
}

#[derive(serde::Serialize, Clone, Debug)]
pub struct TrustSet {
    #[serde(rename = "TransactionType")]
    transaction_type: TransactionType,
    #[serde(rename = "Account")]
    account: Account,
    #[serde(rename = "Fee")]
    fee: Fee,
    #[serde(rename = "LimitAmount")]
    limit_amount: LimitAmout,
    #[serde(rename = "Sequence")]
    sequence: Sequence,
    #[serde(rename = "SigningPubKey")]
    signing_pub_key: SigningPubKey,
    #[serde(rename = "TxnSignature", skip_serializing_if = "Option::is_none")]
    txn_signature: Option<TxnSignature>,
}

impl Signable for TrustSet {
    fn add_signature(mut self, signature: TxnSignature) -> Self {
        self.txn_signature = Some(signature);
        self
    }
}

// TrustSet is a Transaction just like Payment. Ideally we would use an enum for Transaction
impl Serialize for TrustSet {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        let mut fields = vec![
            (
                TransactionType::type_code(),
                TransactionType::field_code(),
                TransactionType::field_id(),
                self.transaction_type.serialize()?,
            ),
            (
                Account::type_code(),
                Account::field_code(),
                Account::field_id(),
                self.account.serialize_standalone()?,
            ),
            (
                Fee::type_code(),
                Fee::field_code(),
                Fee::field_id(),
                self.fee.serialize()?,
            ),
            (
                LimitAmout::type_code(),
                LimitAmout::field_code(),
                LimitAmout::field_id(),
                self.limit_amount.serialize()?,
            ),
            (
                Sequence::type_code(),
                Sequence::field_code(),
                Sequence::field_id(),
                self.sequence.serialize()?,
            ),
            (
                SigningPubKey::type_code(),
                SigningPubKey::field_code(),
                SigningPubKey::field_id(),
                self.signing_pub_key.serialize()?,
            ),
        ];

        if let Some(ref signature) = self.txn_signature {
            fields.push((
                TxnSignature::type_code(),
                TxnSignature::field_code(),
                TxnSignature::field_id(),
                signature.serialize()?,
            ));
        }

        fields.sort_by_key(|(type_code, field_code, _, _)| (*type_code, *field_code));

        let mut result = Vec::new();
        for (_, _, field_id, field_data) in fields {
            result.extend(field_id);
            result.extend(field_data);
        }

        Ok(result)
    }
}

#[derive(serde::Serialize, PartialEq, Clone, Debug)]
pub struct LimitAmout(Token);

impl Serialize for LimitAmout {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        self.0.serialize()
    }
}

impl XrplField for LimitAmout {
    fn type_code() -> u8 {
        Types::Amount as u8
    }
    fn field_code() -> u8 {
        3
    }
}

#[derive(serde::Serialize, Clone, Copy, Debug)]
pub enum TransactionType {
    // Value taken from https://github.com/XRPLF/xrpl.js/blob/main/packages/ripple-binary-codec/src/enums/definitions.json
    // TRANSACTION_TYPES
    Payment = 0,
    TrustSet = 20,
}

impl Serialize for TransactionType {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        let type_bytes = (*self as u16).to_be_bytes().to_vec();
        Ok(type_bytes)
    }
}

impl XrplField for TransactionType {
    fn type_code() -> u8 {
        Types::UInt16 as u8
    }
    fn field_code() -> u8 {
        2
    }
}

#[derive(serde::Serialize, PartialEq, Debug, Clone)]
pub struct Account(String);

impl Serialize for Account {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        const ACCOUNT_PREFIX: [u8; 1] = [0x0];
        decode_base58(&self.0, &ACCOUNT_PREFIX)
    }
}

impl XrplField for Account {
    fn type_code() -> u8 {
        Types::AccountID as u8
    }
    fn field_code() -> u8 {
        1
    }
}

impl Account {
    pub fn serialize_standalone(&self) -> anyhow::Result<Vec<u8>> {
        let mut serialized = vec![0x14]; // AccountID prefix for standalone fields
        serialized.extend(self.serialize()?);
        Ok(serialized)
    }
}

#[derive(serde::Serialize, PartialEq, Debug, Clone)]
pub struct Destination(String);

impl Serialize for Destination {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        const ACCOUNT_PREFIX: [u8; 1] = [0x0];
        decode_base58(&self.0, &ACCOUNT_PREFIX)
    }
}

impl XrplField for Destination {
    fn type_code() -> u8 {
        Types::AccountID as u8
    }
    fn field_code() -> u8 {
        3
    }
}

impl Destination {
    pub fn serialize_standalone(&self) -> anyhow::Result<Vec<u8>> {
        let mut serialized = vec![0x14]; // AccountID prefix for standalone fields
        serialized.extend(self.serialize()?);
        Ok(serialized)
    }
}

#[derive(serde::Serialize, PartialEq, Debug, Clone)]
pub struct Fee(String);

impl Serialize for Fee {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        // Fee is always XRP in drops
        let drops: u64 = self.0.parse()?;
        let xrp_flag = 0x4000000000000000u64;
        let serialized = drops | xrp_flag;
        Ok(serialized.to_be_bytes().to_vec())
    }
}

impl XrplField for Fee {
    fn type_code() -> u8 {
        Types::Amount as u8
    }
    fn field_code() -> u8 {
        8
    }
}

#[derive(serde::Serialize, PartialEq, Debug, Clone)]
pub struct Sequence(u32);

impl Serialize for Sequence {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        Ok(self.0.to_be_bytes().to_vec())
    }
}

impl XrplField for Sequence {
    fn type_code() -> u8 {
        Types::UInt32 as u8
    }
    fn field_code() -> u8 {
        4
    }
}

#[derive(serde::Serialize, PartialEq, Debug, Clone)]
pub struct TxnSignature(Vec<u8>);

impl Serialize for TxnSignature {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        let mut result = Vec::new();
        let data = &self.0;

        if data.len() <= 192 {
            result.push(data.len() as u8);
        } else {
            return Err(anyhow::anyhow!(
                "Signature too long for simple length prefix"
            ));
        }

        // Add signature data
        result.extend(data);
        Ok(result)
    }
}

impl XrplField for TxnSignature {
    fn type_code() -> u8 {
        Types::Blob as u8
    }
    fn field_code() -> u8 {
        4
    }
}

#[derive(serde::Serialize, PartialEq, Debug, Clone)]
pub struct SigningPubKey(Vec<u8>);

impl Serialize for SigningPubKey {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        // Blob fields are length-prefixed
        let mut result = Vec::new();
        let data = &self.0;

        if data.len() <= 192 {
            result.push(data.len() as u8);
        } else {
            return Err(anyhow::anyhow!(
                "Public key too long for simple length prefix"
            ));
        }

        result.extend(data);
        Ok(result)
    }
}

impl XrplField for SigningPubKey {
    fn type_code() -> u8 {
        Types::Blob as u8
    }
    fn field_code() -> u8 {
        3
    }
}

#[derive(serde::Serialize, PartialEq, Debug, Clone)]
pub enum Amount {
    XRP(String),
    Token(Token),
}

#[derive(serde::Serialize, PartialEq, Debug, Clone)]
pub struct Token {
    pub value: String,
    pub currency: Currency,
    pub issuer: Account,
}

impl Serialize for Token {
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        let amount8 = encode_iou_amount_decimal(&self.value)?;
        let currency = self.currency.serialize()?;
        let issuer = self.issuer.serialize()?;

        let mut out = Vec::with_capacity(8 + 20 + 20);
        out.extend_from_slice(&amount8);
        out.extend_from_slice(&currency);
        out.extend_from_slice(&issuer);
        Ok(out)
    }
}

impl Serialize for Amount {
    // https://xrpl.org/docs/references/protocol/binary-format#amount-fields
    fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        match self {
            Amount::XRP(drops) => {
                let drops: u64 = drops.parse()?;
                let xrp_flag = 0x4000000000000000u64;
                let serialized = drops | xrp_flag;
                Ok(serialized.to_be_bytes().to_vec())
            }
            Amount::Token(token) => {
                let out = token.serialize()?;
                Ok(out)
            }
        }
    }
}

// This was AI generated
fn encode_iou_amount_decimal(value_str: &str) -> anyhow::Result<[u8; 8]> {
    const NOT_XRP_BIT: u64 = 1u64 << 63;
    const POSITIVE_BIT: u64 = 1u64 << 62;
    const MANTISSA_MASK: u64 = (1u64 << 54) - 1; // 0x003F_FFFF_FFFF_FFFF
    let mut dec = Decimal::from_str(value_str)?;
    let is_negative = dec.is_sign_negative();
    dec.set_sign_positive(true);

    if dec.is_zero() {
        // Special zero encoding for IOUs: only NOT_XRP bit set.
        return Ok((NOT_XRP_BIT).to_be_bytes());
    }

    // Extract coefficient (integer) and scale (decimal places): dec = coeff * 10^-scale
    let coeff = dec.mantissa(); // i128
    let mut exp: i32 = -(dec.scale() as i32);

    // Normalize mantissa to 15–16 digits
    // Target range: 1_000_000_000_000_000 ..= 9_999_999_999_999_999
    let mut mant = coeff.abs();

    // Upscale small mantissas
    while mant < 1_000_000_000_000_000i128 {
        mant *= 10;
        exp -= 1;
    }
    // Downscale big mantissas with rounding half-up
    while mant > 9_999_999_999_999_999i128 {
        let rem = mant % 10;
        mant /= 10;
        if rem >= 5 {
            mant += 1;
        }
        exp += 1;
    }

    // Bounds check
    anyhow::ensure!((-96..=80).contains(&exp), "IOU exponent out of range");
    anyhow::ensure!(
        (1_000_000_000_000_000..=9_999_999_999_999_999).contains(&mant),
        "IOU mantissa out of range"
    );

    // Pack bits
    let mut v: u64 = NOT_XRP_BIT;
    if !is_negative {
        v |= POSITIVE_BIT;
    } // 1 = positive, 0 = negative
    v |= ((exp + 97) as u64) << 54;
    v |= (mant as u64) & MANTISSA_MASK;

    Ok(v.to_be_bytes())
}

impl XrplField for Amount {
    fn type_code() -> u8 {
        Types::Amount as u8
    }
    fn field_code() -> u8 {
        1
    }
}

#[derive(serde::Serialize, Clone, Copy, Debug)]
pub enum Types {
    AccountID = 8,
    Amount = 6,
    UInt16 = 1,
    UInt32 = 2,
    Blob = 7,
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

        // FIX: This will fail if the response is an error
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

        // FIX: This will fail if the response is an error
        let response: AccountInfoResponse = res.json().await?;

        Ok(response)
    }

    pub async fn send_xrp(
        &self,
        xrp: &str,
        sender: &str,
        sender_secret: &str,
        destination: &str,
    ) -> anyhow::Result<String> {
        let xrp = xrp.parse::<f64>().expect("Invalid XRP amount");
        let drops = (xrp * 1_000_000.0) as u64;

        let account = self.get_account_info(sender).await?;

        let pub_key = self.signing_pubkey_from_secret(sender_secret)?;

        let payment = Payment {
            transaction_type: TransactionType::Payment,
            account: Account(sender.to_string()),
            destination: Destination(destination.to_string()),
            amount: Amount::XRP(drops.to_string()),
            fee: Fee("12".to_string()),
            sequence: Sequence(account.result.account_data.sequence),
            signing_pub_key: SigningPubKey(pub_key),
            txn_signature: None,
        };
        let signed_payment = self.sign_tx(&payment, sender_secret)?;
        let tx = self.submit_signed_transaction(&signed_payment).await?;
        Ok(tx)
    }

    pub async fn trust_set(
        &self,
        limit: Token,
        account: &str,
        account_secret: &str,
    ) -> anyhow::Result<String> {
        let account_info = self.get_account_info(account).await?;

        let pub_key = self.signing_pubkey_from_secret(account_secret)?;

        let trust_set = TrustSet {
            transaction_type: TransactionType::TrustSet,
            account: Account(account.to_string()),
            fee: Fee("12".to_string()),
            limit_amount: LimitAmout(limit),
            sequence: Sequence(account_info.result.account_data.sequence),
            signing_pub_key: SigningPubKey(pub_key),
            txn_signature: None,
        };
        let signed_trust_set = self.sign_tx(&trust_set, account_secret)?;
        let tx = self.submit_signed_transaction(&signed_trust_set).await?;
        Ok(tx)
    }

    pub async fn send_token(
        &self,
        token: Token,
        sender: &str,
        sender_secret: &str,
        destination: &str,
    ) -> anyhow::Result<String> {
        let account = self.get_account_info(sender).await?;

        let pub_key = self.signing_pubkey_from_secret(sender_secret)?;

        let payment = Payment {
            transaction_type: TransactionType::Payment,
            account: Account(sender.to_string()),
            destination: Destination(destination.to_string()),
            amount: Amount::Token(token),
            fee: Fee("12".to_string()),
            sequence: Sequence(account.result.account_data.sequence),
            signing_pub_key: SigningPubKey(pub_key),
            txn_signature: None,
        };
        let signed_payment = self.sign_tx(&payment, sender_secret)?;
        let tx = self.submit_signed_transaction(&signed_payment).await?;
        Ok(tx)
    }

    pub async fn get_tx(&self, tx_hash: &str) -> anyhow::Result<TxResponse> {
        let res = self
            .client
            .post(&self.url)
            .json(&TxRequest {
                method: "tx".to_string(),
                params: vec![TxParams {
                    transaction: tx_hash.to_string(),
                    binary: false,
                }],
            })
            .send()
            .await?;

        let response: TxResponse = res.json().await?;
        Ok(response)
    }

    // We should combine sign_trust_set and sign_payment into a single sign_transaction function
    pub fn sign_tx<T: Serialize + Signable + Clone>(
        &self,
        tx: &T,
        signing_secret: &str,
    ) -> anyhow::Result<String> {
        // https://xrpl.org/docs/references/protocol/binary-format#binary-format
        let serialized_payment = tx.serialize()?;

        let mut to_sign = vec![0x53, 0x54, 0x58, 0x00];
        to_sign.extend(&serialized_payment);

        let mut signing_key = self.convert_ed25519_secret_to_signing_key(signing_secret)?;
        let signature = signing_key.sign(&to_sign);

        let p = tx
            .clone()
            .add_signature(TxnSignature(signature.to_bytes().to_vec()));

        let signed_hex = hex::encode(p.serialize()?);
        Ok(signed_hex)
    }

    pub async fn submit_signed_transaction(&self, signed_blob: &str) -> anyhow::Result<String> {
        let res = self
            .client
            .post(&self.url)
            .json(&SubmitRequest {
                method: "submit".to_string(),
                params: vec![SubmitParams {
                    tx_blob: signed_blob.to_string(),
                }],
            })
            .send()
            .await?;

        let response = res.json().await?;
        match response {
            SubmitResponse::Error(err) => {
                Err(anyhow::anyhow!("Transaction submission error: {:?}", err))
            }
            SubmitResponse::Success { ref result } => {
                if (result.engine_result != "tesSUCCESS") && (result.engine_result != "terQUEUED") {
                    return Err(anyhow::anyhow!(
                        "Transaction submission failed: {:?}",
                        response
                    ));
                }
                let tx_hash = result.tx_json.get("hash").and_then(|h| h.as_str());
                if let Some(hash) = tx_hash {
                    Ok(hash.to_string())
                } else {
                    Err(anyhow::anyhow!("No transaction hash found in response"))
                }
            }
        }
    }
    fn signing_pubkey_from_secret(&self, secret: &str) -> anyhow::Result<Vec<u8>> {
        let sk: SigningKey = self.convert_ed25519_secret_to_signing_key(secret)?;
        let pk32 = sk.verifying_key().to_bytes();

        let mut v = Vec::with_capacity(33);
        v.push(0xED);
        v.extend_from_slice(&pk32);
        Ok(v)
    }

    fn convert_ed25519_secret_to_signing_key(&self, secret: &str) -> anyhow::Result<SigningKey> {
        const ED25519_SEED_PREFIX: [u8; 3] = [0x01, 0xE1, 0x4B];

        let seed16 = decode_base58(secret, &ED25519_SEED_PREFIX)?; // 16 bytes
        if seed16.len() != 16 {
            return Err(anyhow::anyhow!("Unexpected ed25519 seed length"));
        }

        let digest = Sha512::digest(&seed16);
        let secret32: [u8; 32] = digest[..32].try_into().unwrap();

        Ok(SigningKey::from_bytes(&secret32))
    }
}

pub fn decode_base58(input: &str, prefix: &[u8]) -> anyhow::Result<Vec<u8>> {
    let decoded = bs58::decode(input)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .with_check(None)
        .into_vec()?;

    if &decoded[..prefix.len()] != prefix {
        return Err(anyhow::anyhow!("Invalid prefix"));
    }
    Ok(decoded[prefix.len()..].to_vec())
}

#[cfg(test)]
mod tests {

    use super::*;

    pub struct TestCredentials {
        pub address: String,
        pub secret: String,
    }

    impl TestCredentials {
        fn xrp_sender() -> Self {
            Self {
                address: "rMq9JpimJsfAG8ZLFPmGwwd7r2qmuonp9b".to_string(),
                secret: "sEd7NntZzSKBjt72dxCcDw1PqLac96n".to_string(),
            }
        }
        fn sender() -> Self {
            // Fresh credentials from XRPL faucet
            let address = "raYCikrqHGFkDWrcCVmRQkLBHrzd6XPpg7";
            let secret = "sEd7juZaeGDzkmveZLQ25isxG4Ljnx1";

            Self {
                address: address.to_string(),
                secret: secret.to_string(),
            }
        }
        pub fn receiver() -> Self {
            Self {
                address: "rG9CYDUNR1aqsVG7gwQ5X9CkZB2iVCFguT".to_string(),
                secret: "sEdVkEqK9d1sXUwVB56UvnFpYDqGoW3".to_string(),
            }
        }
    }

    async fn wait_for_tx_validation(
        client: &JsonRPCClient,
        tx_hash: &str,
        max_attempts: u32,
        delay_secs: u64,
    ) -> anyhow::Result<serde_json::Value> {
        for attempt in 1..=max_attempts {
            let tx_info = client.get_tx(tx_hash).await.expect("Failed to get tx info");
            match tx_info.result.get("validated") {
                Some(serde_json::Value::Bool(true)) => {
                    println!("Transaction validated!");
                    return Ok(tx_info.result);
                }
                Some(serde_json::Value::Bool(false)) => {
                    // Not validated yet, will retry
                }
                _ => {
                    return Err(anyhow::anyhow!(
                        "Unexpected response structure: {:?}",
                        tx_info.result
                    ));
                }
            }
            println!(
                "Attempt {attempt}/{max_attempts}: Transaction not validated yet. Retrying in {delay_secs} seconds..."
            );
            std::thread::sleep(std::time::Duration::from_secs(delay_secs));
        }
        Err(anyhow::anyhow!(
            "Transaction was not validated within the expected time"
        ))
    }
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
        let sender_creds = TestCredentials::xrp_sender();
        let receiver_creds = TestCredentials::receiver();
        let client = JsonRPCClient::new(url);
        let tx = client
            .send_xrp(
                "0.0001",
                &sender_creds.address,
                &sender_creds.secret,
                &receiver_creds.address,
            )
            .await
            .expect("Failed to send payment");
        println!("🎉 SUCCESS! Transaction submitted!");
        println!("Transaction hash: {tx}");

        let tx_info = client.get_tx(&tx).await.expect("Failed to get tx info");
        assert_eq!(tx_info.result["hash"], tx);
        assert_eq!(tx_info.result["TransactionType"], "Payment");
        assert_eq!(tx_info.result["Account"], sender_creds.address);
        assert_eq!(tx_info.result["Destination"], receiver_creds.address);
        assert_eq!(tx_info.result["Amount"], "100");
    }

    #[tokio::test]
    async fn validate_send_token() {
        let url = "https://s.altnet.rippletest.net:51234/";
        let sender_creds = TestCredentials::sender();
        let receiver_creds = TestCredentials::receiver();
        let client = JsonRPCClient::new(url);

        let _trust_set_tx = client
            .trust_set(
                Token {
                    value: "1000".to_string(),
                    currency: Currency("USD".to_string()),
                    issuer: Account(sender_creds.address.clone()),
                },
                &receiver_creds.address,
                &receiver_creds.secret,
            )
            .await
            .expect("Failed to set trust line");
        println!("🎉 SUCCESS! TrustSet transaction submitted!");
        wait_for_tx_validation(&client, &_trust_set_tx, 10, 2)
            .await
            .expect("Failed to validate TrustSet transaction");
        let tx = client
            .send_token(
                Token {
                    value: "0.1".to_string(),
                    currency: Currency("USD".to_string()),
                    issuer: Account(sender_creds.address.clone()),
                },
                &sender_creds.address,
                &sender_creds.secret,
                &receiver_creds.address,
            )
            .await
            .expect("Failed to send payment");
        println!("🎉 SUCCESS! Transaction submitted!");
        println!("Transaction hash: {tx}");

        let tx_info = client.get_tx(&tx).await.expect("Failed to get tx info");
        assert_eq!(tx_info.result["hash"], tx);
        assert_eq!(tx_info.result["TransactionType"], "Payment");
        assert_eq!(tx_info.result["Account"], sender_creds.address);
        assert_eq!(tx_info.result["Destination"], receiver_creds.address);
        println!("Amount: {:?}", tx_info.result["Amount"]);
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

    #[test]
    fn test_field_ids() {
        assert_eq!(TransactionType::field_id(), vec![0x12]);
        assert_eq!(Account::field_id(), vec![0x81]);
        assert_eq!(Destination::field_id(), vec![0x83]);
        assert_eq!(Amount::field_id(), vec![0x61]);
        assert_eq!(Fee::field_id(), vec![0x68]);
        assert_eq!(Sequence::field_id(), vec![0x24]);
    }

    #[test]
    fn test_xrp_amount_serialization() {
        let xrp_amount = Amount::XRP("1500000".to_string());
        let serialized = xrp_amount.serialize().unwrap();

        assert_eq!(serialized.len(), 8);

        let value = u64::from_be_bytes(serialized.try_into().unwrap());
        assert!(value & 0x4000000000000000 != 0);
        assert_eq!(value & 0x3FFFFFFFFFFFFFFF, 1500000);
    }

    #[test]
    fn test_currency_serialization() {
        let currency = Currency("USD".to_string());
        let serialized = currency.serialize().unwrap();

        assert_eq!(serialized.len(), 20);
        assert_eq!(serialized[0], 0x00);
        assert_eq!(&serialized[12..15], b"USD");
        assert_eq!(&serialized[15..20], &[0u8; 5]);
    }

    #[test]
    fn test_account_serialization() {
        let account = Account("rKWSHJs8A8KAYjKR8Tw5dZYf6QRZqSHwcq".to_string());
        let serialized = account.serialize().unwrap();
        assert_eq!(serialized.len(), 20);

        let standalone = account.serialize_standalone().unwrap();
        assert_eq!(standalone.len(), 21);
        assert_eq!(standalone[0], 0x14);
    }

    #[test]
    fn test_sequence_serialization() {
        let sequence = Sequence(12345);
        let serialized = sequence.serialize().unwrap();
        assert_eq!(serialized.len(), 4);
        assert_eq!(serialized, 12345u32.to_be_bytes());
    }

    #[test]
    fn test_fee_serialization() {
        let fee = Fee("12".to_string());
        let serialized = fee.serialize().unwrap();
        assert_eq!(serialized.len(), 8);

        let value = u64::from_be_bytes(serialized.try_into().unwrap());
        assert!(value & 0x4000000000000000 != 0);
        assert_eq!(value & 0x3FFFFFFFFFFFFFFF, 12);
    }
}
