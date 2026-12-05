"""Reference vectors for euthyna_roles tests (EIP-1559 signing hash, owner secp256k1 signature)."""
import rlp
from eth_utils import keccak, to_bytes
from eth_keys import keys

def eip1559_hash(chain_id, nonce, tip, max_fee, gas, to, value, data):
    payload = rlp.encode([chain_id, nonce, tip, max_fee, gas, to_bytes(hexstr=to), value, data, []])
    return keccak(b"\x02" + payload)

print("keccak_empty", keccak(b"").hex())
data1 = bytes.fromhex("a9059cbb" + "00"*12 + "22"*20 + "%064x" % 5_000_000)
h1 = eip1559_hash(11155111, 7, 1_500_000_000, 30_000_000_000, 60000,
                  "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238", 0, data1)
print("tx1_hash", h1.hex())
h2 = eip1559_hash(11155111, 0, 1_500_000_000, 30_000_000_000, 21000,
                  "0x3333333333333333333333333333333333333333", 10**15, b"")
print("tx2_hash", h2.hex())
pk = keys.PrivateKey(bytes.fromhex("11" * 32))
print("owner_addr", pk.public_key.to_checksum_address())
for name, h in (("hash_1234", 0x1234),):
    sig = pk.sign_msg_hash(h.to_bytes(32, "big"))
    print(name, "r", hex(sig.r), "s", hex(sig.s), "v", sig.v)
