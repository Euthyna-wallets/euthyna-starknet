// Vectors for cairo/tests/test_clear_signing.cairo: viem's EIP-712 hashes of the approvals.
import { hashTypedData } from "viem";
import { approvalTypedData } from "../clear_signing.mjs";
import * as v from "../vault.mjs";

const tx = (over) => ({ chainId: 8453, nonce: 7, to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", value: 0n, data: "0x", gas: 60000n, maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 1_000_000n, ...over });
const transfer = `0xa9059cbb${"22".repeat(20).padStart(64, "0")}${(100_000_000).toString(16).padStart(64, "0")}`;
const owners = [v.owner(1, "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A"), v.owner(6, 0x55n)];
const config = { owners, threshold: 2, guardians: [v.owner(3, 0x66n)], guardianThreshold: 1, adminDelay: 172800, recoveryDelay: 604800 };
export const ACTIONS = {
  payment: { SignEvm: { walletSecret: 5n, tx: tx({ to: "0x2222222222222222222222222222222222222222", value: 15n * 10n ** 17n }) } },
  token_payment: { SignEvm: { walletSecret: 5n, tx: tx({ data: transfer }) } },
  // A transfer that also sends ETH, or with bytes left over, is no plain transfer: shown raw.
  transfer_with_value: { SignEvm: { walletSecret: 5n, tx: tx({ data: transfer, value: 1n }) } },
  transfer_with_more: { SignEvm: { walletSecret: 5n, tx: tx({ data: `${transfer}00` }) } },
  raw: { SignForeign: { walletSecret: 5n, domain: 0n, chain: 8453, payload: "11".repeat(32) } },
  role: { RegisterRole: { inner: 1n, budgetNote: 2n, ownerSalt: 3n } },
  role_change: { SetRole: { index: 1, ownerSalt: 3n, inner: 4n, budgetNote: 2n } },
  role_removed: { SetRole: { index: 1, ownerSalt: 3n, inner: 0n, budgetNote: 0n } },
  owners: { ProposeConfig: config },
  recovery: { ProposeRecovery: { owners, threshold: 1 } },
  cancel_change: { CancelChange: true },
  cancel_recovery: { CancelRecovery: true },
};
export const DIGEST = 0x4a3b2c1d0e0f00112233445566778899aabbccddeeff00112233445566778n;
if (import.meta.url === `file://${process.argv[1]}`) for (const [name, action] of Object.entries(ACTIONS)) console.log(name, hashTypedData(approvalTypedData(action, DIGEST)));
