// Sends Base Sepolia ETH to a vault wallet: BASE_FUNDER_KEY=0x... node scripts/fund_base.mjs <address> <eth>

import { createWalletClient, createPublicClient, http, parseEther } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
const k = process.env.BASE_FUNDER_KEY.startsWith("0x") ? process.env.BASE_FUNDER_KEY : "0x" + process.env.BASE_FUNDER_KEY;
const account = privateKeyToAccount(k);
const w = createWalletClient({ account, chain: baseSepolia, transport: http("https://sepolia.base.org") });
const p = createPublicClient({ chain: baseSepolia, transport: http("https://sepolia.base.org") });
const hash = await w.sendTransaction({ to: process.argv[2], value: parseEther(process.argv[3]) });
await p.waitForTransactionReceipt({ hash });
console.log("funded", process.argv[2], hash);
