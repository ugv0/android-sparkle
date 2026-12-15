#!/usr/bin/env python3
import hashlib, hmac, json, os, shlex, subprocess, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SPARKLE_HASH = "e6194f844a1ccfb930b15bafeb21a536c32c4788de52f4f8977e6f478e81d2a8"

def run_adb(args, timeout=25, binary=False):
    proc = subprocess.run(["adb"] + args, capture_output=True, timeout=timeout)
    if binary:
        return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", "ignore")
    return proc.returncode, proc.stdout.decode("utf-8", "ignore"), proc.stderr.decode("utf-8", "ignore")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Sparkle-Key")

    def _send_json(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        k = (self.headers.get("X-Sparkle-Key") or "").strip()
        h = hashlib.sha256(("ascloud-sparkle:" + k).encode("utf-8")).hexdigest() if k else ""
        if hmac.compare_digest(h, SPARKLE_HASH):
            return True
        self._send_json(401, {"error": "Unauthorized Sparkle access key"})
        return False

    def do_OPTIONS(self):
        self.send_response(200)
        self._cors()
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/health":
            return self._send_json(200, {"ok": True})
        if not self._authed():
            return
        if path == "/status":
            c, out, _ = run_adb(["shell", "getprop", "sys.boot_completed"], timeout=6)
            booted = (c == 0 and out.strip() == "1")
            _, model, _ = run_adb(["shell", "getprop", "ro.product.model"], timeout=6)
            _, ver, _ = run_adb(["shell", "getprop", "ro.build.version.release"], timeout=6)
            return self._send_json(200, {"booted": booted, "model": model.strip() or "Sparkle Android", "androidVersion": ver.strip() or "11"})
        if path == "/screenshot":
            c, png, err = run_adb(["exec-out", "screencap", "-p"], timeout=10, binary=True)
            if c != 0 or not png:
                return self._send_json(503, {"error": err or "Android screen unavailable yet"})
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", "image/png")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(png)))
            self.end_headers()
            self.wfile.write(png)
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        if not self._authed():
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(min(length, 1024 * 1024)) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = {}
        path = self.path.split("?")[0]

        if path == "/input/tap":
            x, y = int(body.get("x", 0)), int(body.get("y", 0))
            c, out, err = run_adb(["shell", "input", "tap", str(x), str(y)])
            return self._send_json(200 if c == 0 else 500, {"ok": c == 0, "out": out or err})

        if path == "/input/swipe":
            x1, y1 = int(body.get("x1", 270)), int(body.get("y1", 700))
            x2, y2 = int(body.get("x2", 270)), int(body.get("y2", 250))
            ms = int(body.get("ms", 260))
            c, out, err = run_adb(["shell", "input", "swipe", str(x1), str(y1), str(x2), str(y2), str(ms)])
            return self._send_json(200 if c == 0 else 500, {"ok": c == 0, "out": out or err})

        if path == "/input/key":
            code = int(body.get("code", 3))
            c, out, err = run_adb(["shell", "input", "keyevent", str(code)])
            return self._send_json(200 if c == 0 else 500, {"ok": c == 0, "out": out or err})

        if path == "/input/text":
            txt = str(body.get("text", "")).replace(" ", "%s")
            c, out, err = run_adb(["shell", "input", "text", shlex.quote(txt)])
            return self._send_json(200 if c == 0 else 500, {"ok": c == 0, "out": out or err})

        if path == "/apps/launch":
            target = str(body.get("target", "settings"))
            if target == "settings":
                c, out, err = run_adb(["shell", "am", "start", "-a", "android.settings.SETTINGS"])
            elif target == "browser":
                url = str(body.get("url", "https://google.com"))
                c, out, err = run_adb(["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", url])
            elif target == "calculator":
                c, out, err = run_adb(["shell", "monkey", "-p", "com.android.calculator2", "1"])
            elif target == "dialer":
                c, out, err = run_adb(["shell", "am", "start", "-a", "android.intent.action.DIAL"])
            else:
                c, out, err = run_adb(["shell", "monkey", "-p", target, "-c", "android.intent.category.LAUNCHER", "1"])
            return self._send_json(200 if c == 0 else 500, {"ok": c == 0, "out": out or err})

        if path == "/apps/install":
            apk_url = str(body.get("apkUrl", "")).strip()
            if not apk_url.startswith("http"):
                return self._send_json(400, {"error": "Valid http/https APK URL required"})
            tmp_apk = "/tmp/sparkle_install.apk"
            urllib.request.urlretrieve(apk_url, tmp_apk)
            c, out, err = run_adb(["install", "-r", tmp_apk], timeout=120)
            return self._send_json(200 if c == 0 else 500, {"ok": c == 0, "out": out + err})

        if path == "/shell":
            cmd = str(body.get("cmd", "")).strip()
            if not cmd:
                return self._send_json(400, {"error": "Command required"})
            c, out, err = run_adb(["shell", cmd], timeout=30)
            return self._send_json(200, {"ok": c == 0, "code": c, "output": (out + err).strip()})

        self._send_json(404, {"error": "Unknown endpoint"})

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
