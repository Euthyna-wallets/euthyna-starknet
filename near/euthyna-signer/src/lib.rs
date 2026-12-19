//! Euthyna signer arm (NEAR): the hands of the Euthyna vault on Starknet.
//!
//! Every wallet of a vault on another chain is a NEAR MPC key derived from (this account,
//! `euthyna/<path>`), where `path = wallet_path(vault, wallet secret, curve, chain)` is a Poseidon
//! hash computed on Starknet: it names no vault. This contract signs with it only after the MPC
//! network verified, on Starknet, a `SignRequested { path, domain, payload_hash }` event emitted by
//! the Euthyna `VaultHub`. The hub emits it only for a vault's own multisig decision (the hub
//! computes the path from the calling vault) or for a role request proven against a leaf that
//! vault inserted. So the vault (owners, roles, hidden policies) decides everything on Starknet,
//! and this contract decides nothing.
//!
//! No owner, no admin method, no upgrade: once deployed, the account's full-access keys are
//! deleted. Changing the hub means deploying a new signer arm (new derived addresses).
//!
//! Flow of `sign(sign_payload, message)`:
//! 1. Anyone passes the MPC foreign-tx payload (Starknet tx id, finality, one `Log` extractor and the
//!    log values) and, for ed25519, the message whose keccak256 the vault bound in the event.
//! 2. The contract checks the log comes from the hub with the `SignRequested` selector (at the
//!    configured finality) or `SignRequestedFinal` (only at L1 finality: large role payments) and
//!    asks the MPC network to verify it (`verify_foreign_transaction`): nodes read Starknet
//!    themselves.
//! 3. On success it requests the signature on the vault path: secp256k1 (EVM, Bitcoin) or ed25519
//!    (Solana).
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
/// Vault-side curve ids (`euthyna_starknet::vault::DOMAIN_*`).
pub const CURVE_SECP256K1: u64 = 0;
pub const CURVE_ED25519: u64 = 1;
pub const MAX_ED25519_MESSAGE: usize = 1232;

#[ext_contract(ext_mpc)]
pub trait MpcContract {
    fn verify_foreign_transaction(&mut self, request: VerifyForeignTransactionRequestArgs);
    fn sign(&mut self, request: SignRequestArgs);
}

/// Parsed `SignRequested` event.
#[near(serializers = [json, borsh])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignRequest {
    pub path_id: [u8; 32],
    pub curve: u64,
    /// secp256k1: the 32-byte hash to sign; ed25519: keccak256 of the message (big-endian).
    pub payload_hash: [u8; 32],
}

impl SignRequest {
    /// Replay key: one signature per (path, curve, payload).
    pub fn id(&self) -> [u8; 32] {
        let mut bytes = Vec::with_capacity(72);
        bytes.extend_from_slice(&self.path_id);
        bytes.extend_from_slice(&self.curve.to_be_bytes());
        bytes.extend_from_slice(&self.payload_hash);
        env::keccak256_array(&bytes)
    }
}

#[near(serializers = [json])]
pub struct Config {
    pub mpc_contract: AccountId,
    pub hub: String,
    pub sign_requested_selector: String,
    pub finality: StarknetFinality,
    pub foreign_tx_domain: u64,
    pub secp256k1_domain: u64,
    pub ed25519_domain: u64,
}

#[near(contract_state)]
#[derive(PanicOnDefault)]
pub struct EuthynaSigner {
    mpc_contract: AccountId,
    hub: [u8; 32],
    sign_requested_selector: [u8; 32],
    finality: StarknetFinality,
    foreign_tx_domain: u64,
    secp256k1_domain: u64,
    ed25519_domain: u64,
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

/// Wallet derivation path: `euthyna/<path>` (32-byte hex). The path is a hash: no vault in it.
pub fn derivation_path(path_id: &[u8; 32]) -> String {
    format!("euthyna/{}", hex::encode(path_id))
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

fn felt_to_u64(felt: &[u8; 32]) -> u64 {
    require!(felt[..24].iter().all(|b| *b == 0), "invalid u64");
    u64::from_be_bytes(felt[24..].try_into().unwrap())
}

impl EuthynaSigner {
    /// Checks the payload targets a `SignRequested` log of the hub and returns it.
    pub fn parse_request(&self, sign_payload: &ForeignTxSignPayload) -> SignRequest {
        let ForeignTxSignPayload::V1(payload) = sign_payload;
        let ForeignChainRpcRequest::Starknet(request) = &payload.request else {
            env::panic_str("not a Starknet request")
        };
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
        require!(log.from_address.0 == self.hub, "log not emitted by the vault hub");
        // keys = [selector, path], data = [curve, hash.low, hash.high]
        require!(log.keys.len() == 2, "unexpected keys");
        // `SignRequested` at the configured finality; `SignRequestedFinal` (large role payments)
        // only once its block is accepted on L1.
        if log.keys[0].0 == self.sign_requested_selector {
            require!(request.finality == self.finality, "unexpected finality");
        } else {
            require!(
                log.keys[0].0 == starknet_selector("SignRequestedFinal"),
                "not a SignRequested event"
            );
            require!(request.finality == StarknetFinality::AcceptedOnL1, "unexpected finality");
        }
        require!(log.data.len() == 3, "unexpected data");
        let StarknetFelt(path_id) = log.keys[1].clone();
        let curve = felt_to_u64(&log.data[0].0);
        require!(curve == CURVE_SECP256K1 || curve == CURVE_ED25519, "unknown curve");
        let payload_hash = u256_from_felts(&log.data[1].0, &log.data[2].0);
        SignRequest { path_id, curve, payload_hash }
    }

    /// MPC payload for the request: the hash itself (secp256k1) or the message bound by its
    /// keccak256 (ed25519).
    pub fn mpc_payload(request: &SignRequest, message: Option<&str>) -> Payload {
        if request.curve == CURVE_SECP256K1 {
            require!(message.is_none(), "no message for secp256k1");
            return Payload::from_legacy_ecdsa(request.payload_hash);
        }
        let message = message.unwrap_or_else(|| env::panic_str("ed25519 needs the message"));
        let bytes = hex::decode(message.trim_start_matches("0x"))
            .unwrap_or_else(|_| env::panic_str("invalid message hex"));
        require!(
            !bytes.is_empty() && bytes.len() <= MAX_ED25519_MESSAGE,
            "invalid message length"
        );
        require!(
            env::keccak256_array(&bytes) == request.payload_hash,
            "message does not match the vault request"
        );
        near_sdk::serde_json::from_value(near_sdk::serde_json::json!({ "Eddsa": hex::encode(&bytes) }))
            .unwrap_or_else(|_| env::panic_str("cannot build ed25519 payload"))
    }
}

#[near]
impl EuthynaSigner {
    #[init]
    pub fn new(
        mpc_contract: AccountId,
        hub: String,
        finality: StarknetFinality,
        foreign_tx_domain: u64,
        secp256k1_domain: u64,
        ed25519_domain: u64,
    ) -> Self {
        Self {
            mpc_contract,
            hub: parse_felt(&hub),
            sign_requested_selector: starknet_selector("SignRequested"),
            finality,
            foreign_tx_domain,
            secp256k1_domain,
            ed25519_domain,
            signed: LookupSet::new(b"s"),
        }
    }

    pub fn get_config(&self) -> Config {
        Config {
            mpc_contract: self.mpc_contract.clone(),
            hub: format!("0x{}", hex::encode(self.hub)),
            sign_requested_selector: format!("0x{}", hex::encode(self.sign_requested_selector)),
            finality: self.finality.clone(),
            foreign_tx_domain: self.foreign_tx_domain,
            secp256k1_domain: self.secp256k1_domain,
            ed25519_domain: self.ed25519_domain,
        }
    }

    /// Path to pass to the MPC `derived_public_key` (predecessor = this account) to get a vault
    /// wallet address.
    pub fn get_derivation_path(&self, path_id: String) -> String {
        derivation_path(&parse_felt(&path_id))
    }

    pub fn is_signed(&self, request: SignRequest) -> bool {
        self.signed.contains(&request.id())
    }

    /// Anyone can relay a vault request; the MPC network verifies it on Starknet.
    /// `message`: hex of the ed25519 message (Solana transaction message), none for secp256k1.
    pub fn sign(&mut self, sign_payload: ForeignTxSignPayload, message: Option<String>) -> Promise {
        let request = self.parse_request(&sign_payload);
        require!(!self.signed.contains(&request.id()), "already signed");
        let mpc_payload = Self::mpc_payload(&request, message.as_deref());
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
                    .on_verified(request, mpc_payload, expected_payload_hash.0),
            )
    }

    #[private]
    pub fn on_verified(
        &mut self,
        request: SignRequest,
        mpc_payload: Payload,
        expected_payload_hash: [u8; 32],
        #[callback_result] result: Result<VerifyForeignTransactionResponse, PromiseError>,
    ) -> Promise {
        let response = result.unwrap_or_else(|_| env::panic_str("MPC verification failed"));
        require!(
            response.payload_hash.0 == expected_payload_hash,
            "MPC verified another payload"
        );
        let path = derivation_path(&request.path_id);
        let domain = if request.curve == CURVE_SECP256K1 {
            self.secp256k1_domain
        } else {
            self.ed25519_domain
        };
        env::log_str(&format!(
            "verified on Starknet: signing 0x{} on path {path} (domain {domain})",
            hex::encode(request.payload_hash)
        ));
        ext_mpc::ext(self.mpc_contract.clone())
            .with_static_gas(MPC_CALL_GAS)
            .with_attached_deposit(MPC_DEPOSIT)
            .sign(SignRequestArgs { path, payload: mpc_payload, domain_id: DomainId(domain) })
            .then(
                Self::ext(env::current_account_id())
                    .with_static_gas(ON_SIGNED_GAS)
                    .on_signed(request.id()),
            )
    }

    #[private]
    pub fn on_signed(
        &mut self,
        request_id: [u8; 32],
        #[callback_result] result: Result<SignatureRequestResponse, PromiseError>,
    ) -> SignatureRequestResponse {
        let signature = result.unwrap_or_else(|_| env::panic_str("MPC signing failed"));
        self.signed.insert(request_id);
        signature
    }
}

#[cfg(test)]
mod tests;
