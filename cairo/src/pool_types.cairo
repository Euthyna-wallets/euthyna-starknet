//! Serde-compatible mirror of `privacy::actions::ClientAction` (starkware-libs/starknet-privacy,
//! PRIVACY-0.14.4-RC.2). Field and variant order MUST match upstream exactly: the account decodes
//! the `compile_actions` calldata the pool passes to `is_custom_signature_valid`.
use starknet::ContractAddress;

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct SetViewingKeyInput {
    pub random: felt252,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct OpenChannelInput {
    pub recipient_addr: ContractAddress,
    pub index: usize,
    pub random: felt252,
    pub salt: felt252,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct OpenSubchannelInput {
    pub recipient_addr: ContractAddress,
    pub recipient_public_key: felt252,
    pub channel_key: felt252,
    pub index: usize,
    pub token: ContractAddress,
    pub salt: felt252,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct CreateEncNoteInput {
    pub recipient_addr: ContractAddress,
    pub recipient_public_key: felt252,
    pub token: ContractAddress,
    pub amount: u128,
    pub index: usize,
    pub salt: u128,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct CreateOpenNoteInput {
    pub recipient_addr: ContractAddress,
    pub recipient_public_key: felt252,
    pub token: ContractAddress,
    pub index: usize,
    pub random: felt252,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct DepositInput {
    pub token: ContractAddress,
    pub amount: u128,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct UseNoteInput {
    pub channel_key: felt252,
    pub token: ContractAddress,
    pub index: usize,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct WithdrawInput {
    pub to_addr: ContractAddress,
    pub token: ContractAddress,
    pub amount: u128,
    pub random: felt252,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct InvokeExternalInput {
    pub contract_address: ContractAddress,
    pub calldata: Span<felt252>,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct ComputeAndInvokeInput {
    pub contract_address: ContractAddress,
    pub compute_additional_data: Span<felt252>,
    pub invoke_additional_data: Span<felt252>,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub enum PoolClientAction {
    SetViewingKey: SetViewingKeyInput,
    OpenChannel: OpenChannelInput,
    OpenSubchannel: OpenSubchannelInput,
    CreateEncNote: CreateEncNoteInput,
    CreateOpenNote: CreateOpenNoteInput,
    Deposit: DepositInput,
    UseNote: UseNoteInput,
    Withdraw: WithdrawInput,
    InvokeExternal: InvokeExternalInput,
    ComputeAndInvoke: ComputeAndInvokeInput,
}
