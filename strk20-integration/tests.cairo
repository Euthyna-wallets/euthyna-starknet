// Test crate of `privacy` as run by Euthyna: harness + Euthyna integration tests.
// (`SUITE=upstream-e2e ./run.sh` runs StarkWare's e2e suite instead; the full upstream suite does
// not fit in 8 GB of RAM when compiled by snforge.)
pub mod generate_reference_data;
pub mod mock_account;
pub mod mock_custom_account;
pub mod mock_delegated_screening;
pub mod mock_invoke_returns;
pub mod mock_reentrancy;
pub mod mock_stark_account;
pub mod screening_vectors;
pub mod test_euthyna_strk20;
pub mod utils_for_tests;
