// Generates a WebAuthn (passkey) assertion over a vault digest, as a browser would, for the Cairo
// cross-check in cairo/tests/test_client_vectors.cairo. Node crypto P-256 = what authenticators use.
import crypto from "node:crypto";
import { webauthnAssertion, passkeyId } from "../passkey.mjs";

const digest = 0x47177980c2f2251c0524efb6939dd7ccba1726e9a115399a5d36ae71ab9aab0n;
const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = publicKey.export({ format: "jwk" });
const x = BigInt(`0x${Buffer.from(jwk.x, "base64url").toString("hex")}`);
const y = BigInt(`0x${Buffer.from(jwk.y, "base64url").toString("hex")}`);
const sign = (data) => crypto.sign("sha256", data, { key: privateKey, dsaEncoding: "ieee-p1363" });
const a = webauthnAssertion({ challenge: digest, rpId: "euthyna.app", origin: "https://euthyna.app", x, y, sign });
console.log(JSON.stringify({ id: `0x${passkeyId(x, y).toString(16)}`, x: `0x${x.toString(16)}`, y: `0x${y.toString(16)}`, r: `0x${a.r.toString(16)}`, s: `0x${a.s.toString(16)}`, authenticatorData: a.authenticatorData.toString("hex"), clientDataJSON: a.clientDataJSON.toString() }, null, 1));
