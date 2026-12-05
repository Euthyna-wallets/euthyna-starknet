// Herodotus Satellite on Starknet: proven Ethereum state read by the role gate's conditions.
// Addresses: HerodotusDev/satellite deployments/prod.json (chain ids SN_MAIN / SN_SEPOLIA).
import { hash } from "starknet";

export const SATELLITE = {
  SN_MAIN: "0x01ba7d4b5707f8878c22fb335763abfc26c2ae157c434d597f6416fe6a79bf2e",
  SN_SEPOLIA: "0x00421cd95f9ddabdd090db74c9429f257cb6bc1ccc339278d1db1de39156676e",
};
export const TIMESTAMP_FIELD = 11; // BlockHeaderField::TIMESTAMP

const MASK128 = (1n << 128n) - 1n;
const u256 = (v) => [BigInt(v) & MASK128, BigInt(v) >> 128n].map((x) => `0x${x.toString(16)}`);

async function call(rpcUrl, contract, entrypoint, calldata) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "starknet_call",
      params: {
        request: { contract_address: contract, entry_point_selector: hash.getSelectorFromName(entrypoint), calldata },
        block_id: "latest",
      },
    }),
  });
  const body = await res.json();
  if (body.error) throw new Error(`${entrypoint}: ${JSON.stringify(body.error)}`);
  return body.result;
}

/** Cairo `Option<u256>`: [0, low, high] = Some, [1] = None. */
const option = (out) => (BigInt(out[0]) === 0n ? (BigInt(out[2]) << 128n) + BigInt(out[1]) : null);

export async function storageSlot({ rpcUrl, satellite, chainId, block, account, slot }) {
  return option(await call(rpcUrl, satellite, "storageSlotSafe", [...u256(chainId), ...u256(block), account, ...u256(slot)]));
}

export async function blockTimestamp({ rpcUrl, satellite, chainId, block }) {
  return option(await call(rpcUrl, satellite, "headerFieldSafe", [...u256(chainId), ...u256(block), `0x${TIMESTAMP_FIELD.toString(16)}`]));
}
