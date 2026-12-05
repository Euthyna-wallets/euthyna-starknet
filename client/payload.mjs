// Builds the NEAR MPC foreign-tx payload (JSON of `ForeignTxSignPayload::V1`) for one Starknet
// event, exactly as MPC nodes will re-extract it (near/mpc foreign-chain-inspector, Starknet):
// log_index = index in the receipt `events`, felts as 32-byte big-endian lowercase hex.
import { hash } from "starknet";

export const AUTHORIZED_SELECTOR = hash.getSelectorFromName("Authorized");

export const felt32 = (value) => BigInt(value).toString(16).padStart(64, "0");

export async function starknetRpc(url, method, params) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${JSON.stringify(body.error)}`);
  return body.result;
}

/** Finds the event index and builds the payload. `match(event)` selects the event. */
export async function buildSignPayload({ rpcUrl, txHash, finality = "AcceptedOnL2", match }) {
  const receipt = await starknetRpc(rpcUrl, "starknet_getTransactionReceipt", { transaction_hash: txHash });
  const logIndex = receipt.events.findIndex(match);
  if (logIndex < 0) throw new Error("event not found in receipt");
  const event = receipt.events[logIndex];
  const payload = {
    V1: {
      request: {
        Starknet: {
          tx_id: felt32(txHash),
          finality,
          extractors: [{ Log: { log_index: logIndex } }],
        },
      },
      values: [
        {
          StarknetExtractedValue: {
            Log: {
              block_hash: felt32(receipt.block_hash),
              block_number: receipt.block_number,
              data: event.data.map(felt32),
              from_address: felt32(event.from_address),
              keys: event.keys.map(felt32),
            },
          },
        },
      ],
    },
  };
  return { payload, logIndex, event, receipt };
}

export const isAuthorizedFrom = (gate) => (event) =>
  BigInt(event.from_address) === BigInt(gate) && BigInt(event.keys[0]) === BigInt(AUTHORIZED_SELECTOR);

// CLI: node payload.mjs <rpc> <txHash> [eventIndexHint]
if (import.meta.url === `file://${process.argv[1]}`) {
  const [rpcUrl, txHash] = process.argv.slice(2);
  const { payload, logIndex, event } = await buildSignPayload({ rpcUrl, txHash, match: () => true });
  console.error(`event #${logIndex} from ${event.from_address}`);
  console.log(JSON.stringify(payload));
}
