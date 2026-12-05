//! Euthyna Starknet gate relay (NEAR).
//!
//! Signs an Ethereum transaction hash with the NEAR MPC network only after the Euthyna role gate on
//! Starknet emitted `Authorized { agent_id, path_id, payload_hash }` for it. The relay knows no
//! policy: the hidden rules are checked on Starknet inside a proven virtual execution.
//!
//! Flow of `relay(sign_payload)`:
//! 1. The caller (anyone) passes the MPC foreign-tx payload: the Starknet `publish` transaction id,
//!    the finality, one `Log` extractor and the log values they read from Starknet.
//! 2. The relay checks the log comes from the configured gate with the `Authorized` selector and
//!    asks the MPC network to verify it (`verify_foreign_transaction`, nodes read Starknet
//!    themselves and only answer for the exact payload hash).
//! 3. On success, the relay requests an ECDSA signature of `payload_hash` on the agent path.
//!    The derived key depends on (this account, path): one Ethereum address per agent.
use near_mpc_sdk::foreign_chain::starknet::{
    StarknetExtractedValue, StarknetExtractor, StarknetFelt, StarknetFinality,
};
use near_mpc_sdk::foreign_chain::{
    DomainId, ExtractedValue, ForeignChainRpcRequest, ForeignTxPayloadVersion,
    ForeignTxSignPayload, VerifyForeignTransactionRequestArgs, VerifyForeignTransactionResponse,
};
use near_mpc_sdk::sign::{Payload, SignRequestArgs, SignatureRequestResponse};
use near_sdk::store::LookupSet;
use near_sdk::{
    env, ext_contract, near, require, AccountId, Gas, NearToken, PanicOnDefault, Promise,
    PromiseError,
};

const MPC_CALL_GAS: Gas = Gas::from_tgas(15);
const ON_VERIFIED_GAS: Gas = Gas::from_tgas(40);
const ON_SIGNED_GAS: Gas = Gas::from_tgas(10);
const MPC_DEPOSIT: NearToken = NearToken::from_yoctonear(1);

#[ext_contract(ext_mpc)]
pub trait MpcContract {
    fn verify_foreign_transaction(&mut self, request: VerifyForeignTransactionRequestArgs);
    fn sign(&mut self, request: SignRequestArgs);
}

/// Parsed `Authorized` event.
#[near(serializers = [json, borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    pub agent_id: [u8; 32],
    pub path_id: [u8; 32],
    /// EIP-1559 signing hash (big-endian).
    pub payload_hash: [u8; 32],
}

#[near(serializers = [json])]
pub struct Config {
    pub owner: AccountId,
    pub mpc_contract: AccountId,
    pub gate: String,
    pub authorized_selector: String,
    pub finality: StarknetFinality,
    pub foreign_tx_domain: u64,
    pub sign_domain: u64,
}

#[near(contract_state)]
#[derive(PanicOnDefault)]
pub struct StarknetGateRelay {
    owner: AccountId,
    mpc_contract: AccountId,
    gate: [u8; 32],
    authorized_selector: [u8; 32],
    finality: StarknetFinality,
    foreign_tx_domain: u64,
    sign_domain: u64,
    signed: LookupSet<[u8; 32]>,
}

/// `starknet_keccak(name)`: keccak256 truncated to 250 bits (Cairo `selector!`).
pub fn starknet_selector(name: &str) -> [u8; 32] {
    let mut hash = env::keccak256_array(name.as_bytes());
    hash[0] &= 0x03;
    hash
}

/// Parses a Starknet felt given as `0x`-prefixed or bare hex, left-padded to 32 bytes.
pub fn parse_felt(hex_str: &str) -> [u8; 32] {
    let clean = hex_str.trim_start_matches("0x");
    require!(clean.len() <= 64, "felt too long");
    let padded = format!("{clean:0>64}");
    let bytes = hex::decode(padded).unwrap_or_else(|_| env::panic_str("invalid hex"));
    bytes.try_into().unwrap()
}

/// Agent derivation path: `euthyna-sn-gate/<agent_id>/<path_id>` (32-byte hex each).
pub fn derivation_path(agent_id: &[u8; 32], path_id: &[u8; 32]) -> String {
    format!("euthyna-sn-gate/{}/{}", hex::encode(agent_id), hex::encode(path_id))
}

/// Cairo serializes a u256 as two felts (low, high); each half fits in 16 bytes.
fn u256_from_felts(low: &[u8; 32], high: &[u8; 32]) -> [u8; 32] {
    require!(low[..16].iter().all(|b| *b == 0), "invalid u256 low");
    require!(high[..16].iter().all(|b| *b == 0), "invalid u256 high");
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&high[16..]);
    out[16..].copy_from_slice(&low[16..]);
    out
}

impl StarknetGateRelay {
    /// Checks the payload targets an `Authorized` log of our gate and returns it.
    pub fn parse_authorization(&self, sign_payload: &ForeignTxSignPayload) -> Authorization {
        let ForeignTxSignPayload::V1(payload) = sign_payload;
        let ForeignChainRpcRequest::Starknet(request) = &payload.request else {
            env::panic_str("not a Starknet request")
        };
        require!(request.finality == self.finality, "unexpected finality");
        require!(request.extractors.len() == 1, "expected exactly one extractor");
        require!(
            matches!(request.extractors[0], StarknetExtractor::Log { .. }),
            "expected a log extractor"
        );
        require!(payload.values.len() == 1, "expected exactly one value");
        let ExtractedValue::StarknetExtractedValue(StarknetExtractedValue::Log(log)) =
            &payload.values[0]
        else {
            env::panic_str("expected a Starknet log value")
        };
        require!(log.from_address.0 == self.gate, "log not emitted by the gate");
        require!(log.keys.len() == 2, "unexpected keys");
        require!(log.keys[0].0 == self.authorized_selector, "not an Authorized event");
        require!(log.data.len() == 3, "unexpected data");
        let StarknetFelt(agent_id) = log.keys[1].clone();
        let StarknetFelt(path_id) = log.data[0].clone();
        let payload_hash = u256_from_felts(&log.data[1].0, &log.data[2].0);
        Authorization { agent_id, path_id, payload_hash }
    }
}

#[near]
impl StarknetGateRelay {
    #[init]
    pub fn new(
        owner: AccountId,
        mpc_contract: AccountId,
        gate: String,
        finality: StarknetFinality,
        foreign_tx_domain: u64,
        sign_domain: u64,
    ) -> Self {
        Self {
            owner,
            mpc_contract,
            gate: parse_felt(&gate),
            authorized_selector: starknet_selector("Authorized"),
            finality,
            foreign_tx_domain,
            sign_domain,
            signed: LookupSet::new(b"s"),
        }
    }

    pub fn get_config(&self) -> Config {
        Config {
            owner: self.owner.clone(),
            mpc_contract: self.mpc_contract.clone(),
            gate: format!("0x{}", hex::encode(self.gate)),
            authorized_selector: format!("0x{}", hex::encode(self.authorized_selector)),
            finality: self.finality.clone(),
            foreign_tx_domain: self.foreign_tx_domain,
            sign_domain: self.sign_domain,
        }
    }

    pub fn get_derivation_path(&self, agent_id: String, path_id: String) -> String {
        derivation_path(&parse_felt(&agent_id), &parse_felt(&path_id))
    }

    pub fn is_signed(&self, payload_hash: String) -> bool {
        self.signed.contains(&parse_felt(&payload_hash))
    }

    /// Owner only: point the relay to a new gate deployment.
    pub fn set_gate(&mut self, gate: String) {
        require!(env::predecessor_account_id() == self.owner, "only owner");
        self.gate = parse_felt(&gate);
    }

    /// Anyone can relay an authorization; the MPC network verifies it on Starknet.
    pub fn relay(&mut self, sign_payload: ForeignTxSignPayload) -> Promise {
        let authorization = self.parse_authorization(&sign_payload);
        require!(!self.signed.contains(&authorization.payload_hash), "already signed");
        let expected_payload_hash = sign_payload
            .compute_msg_hash()
            .unwrap_or_else(|_| env::panic_str("cannot hash payload"));
        let ForeignTxSignPayload::V1(payload) = sign_payload;
        ext_mpc::ext(self.mpc_contract.clone())
            .with_static_gas(MPC_CALL_GAS)
            .with_attached_deposit(MPC_DEPOSIT)
            .verify_foreign_transaction(VerifyForeignTransactionRequestArgs {
                request: payload.request,
                domain_id: DomainId(self.foreign_tx_domain),
                payload_version: ForeignTxPayloadVersion::V1,
                expected_payload_hash: Some(expected_payload_hash.clone()),
            })
            .then(
                Self::ext(env::current_account_id())
                    .with_static_gas(ON_VERIFIED_GAS)
                    .on_verified(authorization, expected_payload_hash.0),
            )
    }

    #[private]
    pub fn on_verified(
        &mut self,
        authorization: Authorization,
        expected_payload_hash: [u8; 32],
        #[callback_result] result: Result<VerifyForeignTransactionResponse, PromiseError>,
    ) -> Promise {
        let response = result.unwrap_or_else(|_| env::panic_str("MPC verification failed"));
        require!(
            response.payload_hash.0 == expected_payload_hash,
            "MPC verified another payload"
        );
        let path = derivation_path(&authorization.agent_id, &authorization.path_id);
        env::log_str(&format!(
            "verified on Starknet: signing 0x{} on path {path}",
            hex::encode(authorization.payload_hash)
        ));
        ext_mpc::ext(self.mpc_contract.clone())
            .with_static_gas(MPC_CALL_GAS)
            .with_attached_deposit(MPC_DEPOSIT)
            .sign(SignRequestArgs {
                path,
                payload: Payload::from_legacy_ecdsa(authorization.payload_hash),
                domain_id: DomainId(self.sign_domain),
            })
            .then(
                Self::ext(env::current_account_id())
                    .with_static_gas(ON_SIGNED_GAS)
                    .on_signed(authorization.payload_hash),
            )
    }

    #[private]
    pub fn on_signed(
        &mut self,
        payload_hash: [u8; 32],
        #[callback_result] result: Result<SignatureRequestResponse, PromiseError>,
    ) -> SignatureRequestResponse {
        let signature = result.unwrap_or_else(|_| env::panic_str("MPC signing failed"));
        self.signed.insert(payload_hash);
        signature
    }
}

#[cfg(test)]
mod tests;
