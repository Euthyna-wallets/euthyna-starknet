//! Minimal mirror of the Herodotus Satellite EVM fact registry interface
//! (HerodotusDev/satellite, `cairo/src/evm_fact_registry.cairo`). Deployed on Starknet Sepolia at
//! 0x00421cd95f9ddabdd090db74c9429f257cb6bc1ccc339278d1db1de39156676e and on Starknet mainnet at
//! 0x01ba7d4b5707f8878c22fb335763abfc26c2ae157c434d597f6416fe6a79bf2e (deployments/prod.json).
//! Variant order matters: `BlockHeaderField` is serialized by index.
use starknet::EthAddress;

#[derive(Drop, Serde, Copy, PartialEq, Debug)]
pub enum BlockHeaderField {
    PARENT_HASH,
    OMMERS_HASH,
    BENEFICIARY,
    STATE_ROOT,
    TRANSACTIONS_ROOT,
    RECEIPTS_ROOT,
    LOGS_BLOOM,
    DIFFICULTY,
    NUMBER,
    GAS_LIMIT,
    GAS_USED,
    TIMESTAMP,
    EXTRA_DATA,
    MIX_HASH,
    NONCE,
}

#[starknet::interface]
pub trait IEvmFactRegistry<T> {
    fn headerFieldSafe(
        self: @T, chain_id: u256, block_number: u256, field: BlockHeaderField,
    ) -> Option<u256>;
    fn storageSlotSafe(
        self: @T, chain_id: u256, block_number: u256, account: EthAddress, slot_index: u256,
    ) -> Option<u256>;
}

/// Test double with the same interface: values are set by the test.
#[starknet::interface]
pub trait IMockEvmFactRegistry<T> {
    fn set_slot(
        ref self: T,
        chain_id: u256,
        block_number: u256,
        account: EthAddress,
        slot_index: u256,
        value: u256,
    );
    fn set_timestamp(ref self: T, chain_id: u256, block_number: u256, timestamp: u256);
}

#[starknet::contract]
pub mod MockEvmFactRegistry {
    use starknet::EthAddress;
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use super::BlockHeaderField;

    #[storage]
    struct Storage {
        slot_set: Map<(u256, u256, EthAddress, u256), bool>,
        slot_value: Map<(u256, u256, EthAddress, u256), u256>,
        timestamp_set: Map<(u256, u256), bool>,
        timestamp_value: Map<(u256, u256), u256>,
    }

    #[abi(embed_v0)]
    impl RegistryImpl of super::IEvmFactRegistry<ContractState> {
        fn headerFieldSafe(
            self: @ContractState, chain_id: u256, block_number: u256, field: BlockHeaderField,
        ) -> Option<u256> {
            let key = (chain_id, block_number);
            if field == BlockHeaderField::TIMESTAMP && self.timestamp_set.read(key) {
                Some(self.timestamp_value.read(key))
            } else {
                None
            }
        }

        fn storageSlotSafe(
            self: @ContractState,
            chain_id: u256,
            block_number: u256,
            account: EthAddress,
            slot_index: u256,
        ) -> Option<u256> {
            let key = (chain_id, block_number, account, slot_index);
            if self.slot_set.read(key) {
                Some(self.slot_value.read(key))
            } else {
                None
            }
        }
    }

    #[abi(embed_v0)]
    impl MockImpl of super::IMockEvmFactRegistry<ContractState> {
        fn set_slot(
            ref self: ContractState,
            chain_id: u256,
            block_number: u256,
            account: EthAddress,
            slot_index: u256,
            value: u256,
        ) {
            let key = (chain_id, block_number, account, slot_index);
            self.slot_set.write(key, true);
            self.slot_value.write(key, value);
        }

        fn set_timestamp(
            ref self: ContractState, chain_id: u256, block_number: u256, timestamp: u256,
        ) {
            self.timestamp_set.write((chain_id, block_number), true);
            self.timestamp_value.write((chain_id, block_number), timestamp);
        }
    }
}
