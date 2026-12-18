// The test networks' wallet seed: path ids are derived from it (`walletPathId`, `rolePathId`), never
// labels. Kept in the scripts' state file, created once.
import { randomWalletSeed } from "../vault.mjs";

export function walletSeed(state, save) {
  if (process.env.WALLET_SEED) return BigInt(process.env.WALLET_SEED);
  if (!state.walletSeed) {
    if (!save) throw new Error("no wallet seed: set WALLET_SEED or run a script that creates it");
    state.walletSeed = `0x${randomWalletSeed().toString(16)}`;
    save();
  }
  return BigInt(state.walletSeed);
}
