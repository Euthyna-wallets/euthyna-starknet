// Off-chain order protocols, signed as EIP-712 typed data by the role's wallet: CoW Swap orders and
// Hyperliquid actions. The proof checks the fields: the buyer / destination is the vault's wallet.
import { hashDomain, zeroAddress } from "viem";
import { allowCall, allowTyped, eq, oneOf, or, self, spend } from "../permissions/builder.mjs";
import { erc20Approve } from "./evm.mjs";

// ------------------------------------------------------------------ CoW Swap (GPv2)

export const COW_SETTLEMENT = "0x9008D19f58AAbD9eD0D60971565AA8510560ab41";
export const COW_VAULT_RELAYER = "0xC92E8bdf79f0507f65a392b0ab4667716BFE0110";
export const COW_ORDER_TYPES = {
  Order: [
    { name: "sellToken", type: "address" }, { name: "buyToken", type: "address" }, { name: "receiver", type: "address" },
    { name: "sellAmount", type: "uint256" }, { name: "buyAmount", type: "uint256" }, { name: "validTo", type: "uint32" },
    { name: "appData", type: "bytes32" }, { name: "feeAmount", type: "uint256" }, { name: "kind", type: "string" },
    { name: "partiallyFillable", type: "bool" }, { name: "sellTokenBalance", type: "string" }, { name: "buyTokenBalance", type: "string" },
  ],
};
const EIP712_DOMAIN = [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" }];
export const cowDomainSeparator = (chainId) => BigInt(hashDomain({ domain: { name: "Gnosis Protocol", version: "v2", chainId, verifyingContract: COW_SETTLEMENT }, types: { EIP712Domain: EIP712_DOMAIN } }));

/** Sell orders whose proceeds go to the role's wallet (receiver 0 = the owner, or itself), ERC-20
 *  balances only; what is sold is charged to the budget. */
export function cow({ chainId, tokensIn, tokensOut }) {
  return [
    allowTyped({
      chainId, domainSeparator: cowDomainSeparator(chainId), types: COW_ORDER_TYPES, primaryType: "Order", label: "CoW sell order",
      where: { ...spend("sellToken", "sellAmount", tokensIn), buyToken: oneOf(tokensOut.map((t) => t.address)), receiver: or(eq(zeroAddress), self()), kind: eq("sell"), sellTokenBalance: eq("erc20"), buyTokenBalance: eq("erc20") },
    }),
    ...erc20Approve({ chainId, tokens: tokensIn, spenders: [COW_VAULT_RELAYER] }),
  ];
}

// ------------------------------------------------------------------ Hyperliquid

const hlDomain = (signatureChainId) => BigInt(hashDomain({ domain: { name: "HyperliquidSignTransaction", version: "1", chainId: signatureChainId, verifyingContract: zeroAddress }, types: { EIP712Domain: EIP712_DOMAIN } }));
const HL = {
  "HyperliquidTransaction:ApproveAgent": [{ name: "hyperliquidChain", type: "string" }, { name: "agentAddress", type: "address" }, { name: "agentName", type: "string" }, { name: "nonce", type: "uint64" }],
  "HyperliquidTransaction:UsdSend": [{ name: "hyperliquidChain", type: "string" }, { name: "destination", type: "string" }, { name: "amount", type: "string" }, { name: "time", type: "uint64" }],
  "HyperliquidTransaction:Withdraw": [{ name: "hyperliquidChain", type: "string" }, { name: "destination", type: "string" }, { name: "amount", type: "string" }, { name: "time", type: "uint64" }],
};
const typesOf = (primaryType) => ({ [primaryType]: HL[primaryType] });

/** Trading on Hyperliquid through session keys (`agents`: they can trade, never withdraw), and
 *  withdrawals / USDC transfers only to the role's own wallet (`selfAddress`, as Hyperliquid writes
 *  it: lowercase). Amounts are strings there: not charged to the budget. */
export function hyperliquid({ testnet = false, agents, selfAddress }) {
  const signatureChainId = testnet ? 421614 : 42161;
  const chain = testnet ? "Testnet" : "Mainnet";
  const domainSeparator = hlDomain(signatureChainId);
  const me = String(selfAddress).toLowerCase();
  return [
    allowTyped({ chainId: signatureChainId, domainSeparator, types: typesOf("HyperliquidTransaction:ApproveAgent"), primaryType: "HyperliquidTransaction:ApproveAgent", label: "Hyperliquid approve agent", where: { hyperliquidChain: eq(chain), agentAddress: oneOf(agents) } }),
    allowTyped({ chainId: signatureChainId, domainSeparator, types: typesOf("HyperliquidTransaction:Withdraw"), primaryType: "HyperliquidTransaction:Withdraw", label: "Hyperliquid withdraw to the wallet", where: { hyperliquidChain: eq(chain), destination: eq(me) } }),
    allowTyped({ chainId: signatureChainId, domainSeparator, types: typesOf("HyperliquidTransaction:UsdSend"), primaryType: "HyperliquidTransaction:UsdSend", label: "Hyperliquid USDC to the wallet", where: { hyperliquidChain: eq(chain), destination: eq(me) } }),
  ];
}
void allowCall;
