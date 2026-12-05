"""Call a NEAR view method: near_view.py <network> <account> <method> [json-args]"""
import base64
import json
import sys
import urllib.request

network, account, method = sys.argv[1:4]
args = sys.argv[4] if len(sys.argv) > 4 else "{}"
body = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "query",
    "params": {
        "request_type": "call_function",
        "finality": "final",
        "account_id": account,
        "method_name": method,
        "args_base64": base64.b64encode(args.encode()).decode(),
    },
}
req = urllib.request.Request(
    f"https://rpc.{network}.near.org",
    data=json.dumps(body).encode(),
    headers={"Content-Type": "application/json"},
)
resp = json.load(urllib.request.urlopen(req, timeout=30))
if "result" in resp and "result" in resp["result"]:
    print(bytes(resp["result"]["result"]).decode())
else:
    print(json.dumps(resp), file=sys.stderr)
    sys.exit(1)
