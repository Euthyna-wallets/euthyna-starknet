// A vault's bank account at Noah (docs.noah.com), the regulated partner that holds the euros:
// - Noah verifies the holder (hosted KYC / KYB; in the sandbox, a fictitious holder verified at once);
// - then an IBAN whose euros settle as EURC in the vault's own EVM wallet (read from the vault,
//   never from a request): what the account receives by bank is spendable by its rules at once;
// - paying a bank account: Noah prices the payout and gives a single-use deposit address for
//   exactly that amount; sending the EURC there is a proposal of the owners (or a member's request
//   they approve), like any payment.
// Noah is a trusted third party for the fiat side (it holds the euros between bank and chain). A
// bank account ties the vault to its verified holder at Noah: opt-in, per vault.
import crypto from "node:crypto";
import { ApiError, bad, conflict } from "./http.mjs";

export const customerIdOf = (vaultId) => `eut-${crypto.createHash("sha256").update(String(vaultId).toLowerCase()).digest("hex").slice(0, 38)}`;
const RAIL = { sandbox: { network: "BaseTestSepolia", crypto: "EURC_TEST", chainId: 84532, token: "0x623ef90571256F905B2Fde947dC33098BdD8F4d8", decimals: 6 }, production: { network: "Base", crypto: "EURC", chainId: 8453, token: "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42", decimals: 6 } };

export class Noah {
  constructor({ apiUrl, apiKey, fetch: f = globalThis.fetch }) {
    Object.assign(this, { apiUrl: apiUrl.replace(/\/$/, ""), apiKey, f });
    this.sandbox = new URL(apiUrl).hostname.includes("sandbox");
  }

  async call(method, path, body) {
    const res = await this.f(`${this.apiUrl}${path}`, { method, headers: { "X-Api-Key": this.apiKey, "content-type": "application/json", accept: "application/json" }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(30_000) });
    const text = await res.text();
    if (!res.ok) {
      let detail = text.slice(0, 300);
      try {
        const j = JSON.parse(text);
        detail = [j.Detail, j.RequestExtension?.Body?.map((x) => `${x.Field}: ${x.Description}`).join("; ")].filter(Boolean).join(": ") || detail;
      } catch {
        /* text */
      }
      const e = new ApiError(res.status === 404 ? 404 : res.status >= 500 ? 502 : 400, res.status === 404 ? "not_found" : "partner_refused", `Noah ${method} ${path.split("?")[0]}: ${detail}`);
      e.partnerStatus = res.status;
      throw e;
    }
    return text ? JSON.parse(text) : {};
  }
}

export class VaultBank {
  /** `noah`: Noah | null; `verification`: "hosted" | "reliance" (sandbox only: fictitious holder). */
  constructor({ noah, store, events, returnUrl = "https://app.euthyna.io/private/settings/bank", verification = "hosted", erc20Balance }) {
    if (verification === "reliance" && noah && !noah.sandbox) throw new Error("reliance verification: sandbox only");
    Object.assign(this, { noah, store, events, returnUrl, verification, erc20Balance });
  }

  partner() {
    if (!this.noah) throw new ApiError(404, "not_found", "no bank partner on this service (NOAH_API_KEY)");
    return this.noah;
  }

  rail() {
    return RAIL[this.partner().sandbox ? "sandbox" : "production"];
  }

  async verificationOf(customerId) {
    try {
      const c = await this.partner().call("GET", `/customers/${customerId}`);
      const s = c.Verifications?.Status;
      return s === "Approved" ? "approved" : s === "Declined" ? "declined" : "pending";
    } catch (e) {
      if (e.partnerStatus === 404) return "none";
      throw e;
    }
  }

  async view(doc) {
    if (!this.noah) return { configured: false };
    const customerId = customerIdOf(doc.id);
    const account = doc.bank ?? null;
    const [verification, txs] = await Promise.all([
      this.verificationOf(customerId).catch(() => "pending"),
      account ? this.partner().call("GET", `/transactions?CustomerID=${customerId}&PageSize=20&SortDirection=DESC`).catch(() => ({ Items: [] })) : { Items: [] },
    ]);
    const rail = this.rail();
    return {
      configured: true, sandbox: this.noah.sandbox, verification, verificationMode: this.verification === "reliance" ? "simulated" : "hosted",
      account: account ? { iban: account.iban, bic: account.bic, bankName: account.bankName, holder: account.holder, currency: "EUR", settlesAs: account.crypto, chain: rail.chainId, token: rail.token, destination: account.destination } : null,
      // Noah's legs, from its side: euros in, EURC out to the vault; EURC in from the vault, euros out.
      transfers: (txs.Items ?? []).map((t) => {
        const fiat = t.FiatPayment ?? null;
        const kind = fiat ? (t.Direction === "In" ? "bank_deposit" : "bank_payout") : t.Direction === "Out" ? "settled_to_vault" : "received_from_vault";
        return { id: t.ID, kind, created: t.Created, status: t.Status, amount: fiat?.Amount ?? t.Amount ?? null, currency: fiat?.FiatCurrency ?? t.CryptoCurrency, fee: fiat?.FeeAmount ?? null, transactionHash: /^0x[0-9a-fA-F]{64}$/.test(t.PublicID ?? "") ? t.PublicID : null };
      }),
    };
  }

  /** Noah verifies the holder: its hosted page (a URL to open), or in the sandbox a fictitious holder. */
  async onboard(doc, { holder = "business", email, companyName, country } = {}) {
    const noah = this.partner();
    const customerId = customerIdOf(doc.id);
    if (!["individual", "business"].includes(holder)) throw bad("holder: individual or business");
    if (this.verification === "reliance") {
      const tag = customerId.slice(4, 12).toUpperCase();
      const address = { Street: "1 Rue du Bac a Sable", City: "Nantes", PostCode: "44000", State: "Loire-Atlantique", Country: "FR" };
      await noah.call("PUT", `/customers/${customerId}`, holder === "individual"
        ? { Type: "Individual", FullName: { FirstName: "Sandbox", LastName: `Tester ${tag}` }, DateOfBirth: "1990-01-01", Nationality: "FR", Identities: [{ IssuingCountry: "FR", IDNumber: `SANDBOX${tag}`, IDType: "NationalIDCard" }], PrimaryResidence: address }
        : { Type: "Business", RegisteredName: `Sandbox Test Company ${tag}`, RegistrationNumber: `SANDBOX-${tag}`, EntityType: "LimitedLiabilityCompany", RegistrationCountry: "FR", RegisteredAddress: address, IncorporationDate: "2020-01-01", TaxID: `SANDBOX-TAX-${tag}` });
      return { hostedUrl: null, verification: await this.verificationOf(customerId) };
    }
    if (holder === "individual" ? !email : !(companyName && country)) throw bad("individual: email; business: companyName and country");
    await noah.call("POST", `/onboarding/${customerId}/prefill`, holder === "individual" ? { Type: "IndividualCustomerPrefill", Email: email } : { Type: "BusinessCustomerPrefill", CompanyName: companyName, RegistrationCountry: country });
    const s = await noah.call("POST", `/onboarding/${customerId}`, { Metadata: {}, ReturnURL: this.returnUrl, CustomerType: holder === "individual" ? "Individual" : "Business", FiatOptions: [{ FiatCurrencyCode: "EUR" }] });
    return { hostedUrl: s.HostedURL ?? null, verification: await this.verificationOf(customerId) };
  }

  /** The IBAN, once the holder is approved: its euros settle in the vault's EVM wallet only. */
  async openIban(doc) {
    if (doc.bank) return doc.bank;
    const customerId = customerIdOf(doc.id);
    // Noah's replicas can lag a few seconds behind an approval.
    let verification = "pending";
    for (let i = 0; i < 5 && verification !== "approved"; i++) {
      verification = await this.verificationOf(customerId);
      if (verification !== "approved" && i < 4) await new Promise((r) => setTimeout(r, 2000));
    }
    if (verification !== "approved") throw new ApiError(409, "verification_pending", "Noah has not approved the holder yet");
    const rail = this.rail();
    const address = doc.wallets.evm;
    // Right after an approval, Noah may not offer the channels yet: a few tries.
    let v;
    for (let i = 0; ; i++) {
      try {
        v = await this.partner().call("POST", "/workflows/bank-deposit-to-onchain-address", { CustomerID: customerId, FiatCurrency: "EUR", CryptoCurrency: rail.crypto, Network: rail.network, DestinationAddress: { Address: address } });
        break;
      } catch (e) {
        if (i >= 6 || !/no allowed channels/i.test(e.message)) throw e;
        await new Promise((r) => setTimeout(r, 3000));
      }
    }
    if (String(v.DestinationAddress?.Address ?? "").toLowerCase() !== address.toLowerCase()) throw new ApiError(502, "destination_mismatch", "the partner returned another settlement address; nothing was saved");
    const bank = { customerId, iban: v.AccountNumber, bic: v.BankCode, bankName: v.BankName, holder: v.AccountHolderName, paymentMethodId: v.PaymentMethodID, virtualAccountId: v.VirtualAccountID, crypto: v.CryptoCurrency, network: v.Network, destination: address, openedAt: new Date().toISOString() };
    this.store.update("vaults", doc.id, { bank });
    this.events.emit(doc.id, "bank.opened", { iban: `${bank.iban.slice(0, 4)}…${bank.iban.slice(-4)}` });
    return bank;
  }

  /** Sandbox: a SEPA transfer arriving on the IBAN. */
  async simulateDeposit(doc, amount) {
    if (!this.partner().sandbox) throw bad("deposits are simulated in the sandbox only");
    if (!doc.bank) throw conflict("open the IBAN first");
    if (!/^\d+(\.\d+)?$/.test(String(amount ?? ""))) throw bad("amount: decimal euros");
    return this.partner().call("POST", "/sandbox/fiat-deposit/simulate", { PaymentMethodID: doc.bank.paymentMethodId, FiatAmount: String(amount), FiatCurrency: "EUR", Reference: "Euthyna test" });
  }

  /** Payout rails from the account's euros (limits, delay, rate, fee on 100). */
  async rails(doc, { country = "FR", currency = "EUR" } = {}) {
    const rail = this.rail();
    const q = new URLSearchParams({ Country: country, FiatCurrency: currency, CryptoCurrency: rail.crypto, FiatAmount: "100", ...(doc.bank ? { CustomerID: doc.bank.customerId } : {}) });
    const out = await this.partner().call("GET", `/channels/sell?${q}`);
    return (out.Items ?? []).map((c) => ({ id: c.ID, method: c.PaymentMethodType, minimum: c.Limits?.MinLimit ?? null, maximum: c.Limits?.MaxLimit ?? null, seconds: c.ProcessingSeconds ?? null, rate: c.Rate ?? null, feeOn100: c.Calculated?.TotalFee ?? null }));
  }

  /**
   * A bank payout: Noah prices `amount` EURC to the payee's IBAN and answers a single-use deposit
   * address for exactly that amount from the vault's wallet. The caller then proposes the EURC
   * transfer there (owners' approval).
   */
  async preparePayout(doc, { iban, name, holderType = "Business", amount, reference = "Euthyna", channel }) {
    if (!doc.bank) throw conflict("open the IBAN first");
    const clean = String(iban ?? "").replace(/\s+/g, "").toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) throw bad("iban: an IBAN");
    if (!name) throw bad("name: the account holder");
    if (!/^\d+(\.\d+)?$/.test(String(amount ?? ""))) throw bad("amount: EURC, decimal");
    const rail = this.rail();
    const channelId = channel ?? (await this.rails(doc)).find((c) => c.method === "BankSepa" || /sepa/i.test(c.method))?.id;
    if (!channelId) throw new ApiError(502, "partner_refused", "no SEPA payout channel for this account");
    const holder = holderType === "Business" ? { AccountHolderType: "Business", Name: name } : { AccountHolderType: "Individual", Name: { FirstName: name.split(" ")[0], LastName: name.split(" ").slice(1).join(" ") || "-" } };
    const prepared = await this.partner().call("POST", "/transactions/sell/prepare", { ChannelID: channelId, CryptoCurrency: rail.crypto, CustomerID: doc.bank.customerId, CryptoAmount: String(amount), DelayedSell: true, Form: { AccountHolderName: holder, BankDetails: { AccountNumber: clean }, Reference: reference.replace(/[^A-Za-z0-9 +\-/?.:,()']/g, "").slice(0, 140) || "Euthyna" } });
    const expiry = new Date(Date.now() + 3 * 86_400_000).toISOString();
    const rule = await this.partner().call("POST", "/workflows/onchain-deposit-to-payment-method", {
      CustomerID: doc.bank.customerId, CryptoCurrency: rail.crypto, FormSessionID: prepared.FormSessionID,
      Trigger: { Type: "SingleOnchainDepositSourceTriggerInput", SourceAddress: doc.wallets.evm, Nonce: crypto.randomUUID(), Expiry: expiry, Conditions: [{ Network: rail.network, AmountConditions: [{ ComparisonOperator: "EQ", Value: String(amount) }] }] },
    });
    const deposit = rule.Conditions?.[0]?.DestinationAddress?.Address;
    if (!/^0x[0-9a-fA-F]{40}$/.test(deposit ?? "")) throw new ApiError(502, "partner_refused", "Noah gave no deposit address");
    return { ruleId: rule.RuleID, depositAddress: deposit, amount: String(amount), fiatAmount: prepared.FiatAmount ?? null, expiry, chain: rail.chainId, token: rail.token, ibanHint: `${clean.slice(0, 4)}…${clean.slice(-4)}`, name };
  }
}
