#!/usr/bin/env python3
"""Controller CLI for muse-agent.

Relay mode (remote, no Tailscale):
  RELAY_URL=https://muse-relay.<you>.workers.dev CONTROLLER_TOKEN=... \
    python3 tools/agentctl.py windows
    python3 tools/agentctl.py open_app '{"name":"Spotifast"}'
    python3 tools/agentctl.py screenshot '{}' --save shot.png

Direct mode (same machine / LAN):
  AGENT_URL=http://127.0.0.1:8765 AGENT_TOKEN=... python3 tools/agentctl.py ping
"""
import argparse, base64, json, os, sys, time, urllib.request

def call(url, token, method="POST", body=None):
    req = urllib.request.Request(url, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action")
    ap.add_argument("params", nargs="?", default="{}")
    ap.add_argument("--save", help="save png_base64 result to this file")
    ap.add_argument("--timeout", type=int, default=60)
    args = ap.parse_args()
    params = json.loads(args.params)

    relay, ctoken = os.environ.get("RELAY_URL"), os.environ.get("CONTROLLER_TOKEN")
    direct, atoken = os.environ.get("AGENT_URL"), os.environ.get("AGENT_TOKEN")
    if relay and ctoken:
        base = relay.rstrip("/")
        status, resp = call(f"{base}/command", ctoken, body={"action": args.action, "params": params})
        if status != 200:
            sys.exit(f"relay command failed {status}: {resp}")
        deadline = time.time() + args.timeout
        while time.time() < deadline:
            status, resp = call(f"{base}/result?id={resp['id']}", ctoken, method="GET")
            if status == 200:
                break
            time.sleep(0.5)
        else:
            sys.exit("timed out waiting for agent (is muse-agent running?)")
    elif direct and atoken:
        status, resp = call(f"{direct.rstrip('/')}/cmd", atoken,
                            body={"action": args.action, "params": params})
        if status != 200:
            sys.exit(f"agent failed {status}: {resp}")
    else:
        sys.exit("set RELAY_URL+CONTROLLER_TOKEN or AGENT_URL+AGENT_TOKEN")

    if not resp.get("ok"):
        sys.exit(f"error: {resp.get('error')}")
    result = resp["result"]
    if args.save and "png_base64" in result:
        with open(args.save, "wb") as f:
            f.write(base64.b64decode(result.pop("png_base64")))
        print(f"saved {args.save}")
    print(json.dumps(result, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
