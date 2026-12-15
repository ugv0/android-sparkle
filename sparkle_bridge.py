#!/usr/bin/env python3
import hashlib, hmac, io, json, os, shlex, struct, subprocess, threading, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from PIL import Image

BRIDGE_SECRET = os.environ.get("SPARKLE_BRIDGE_SECRET", "").strip()

FRAME_LOCK = threading.Condition()
LATEST_JPEG = None
LATEST_SEQ = 0
SCREEN_W = 540
SCREEN_H = 1200
LAST_ACTIVE = time.time()

def touch_activity():
    global LAST_ACTIVE
    LAST_ACTIVE = time.time()

def run_adb(args, timeout=25, binary=False):
    proc = subprocess.run(["adb"] + args, capture_output=True, timeout=timeout)
    if binary:
        return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", "ignore")
    return proc.returncode, proc.stdout.decode("utf-8", "ignore"), proc.stderr.decode("utf-8", "ignore")

def capture_raw_jpeg():
    global SCREEN_W, SCREEN_H
    c, raw, _ = run_adb(["exec-out", "screencap"], timeout=6, binary=True)
    if c != 0 or not raw or len(raw) < 16:
        return None
    w, h, _ = struct.unpack("<III", raw[:12])
    expected_px = w * h * 4
    if w <= 0 or h <= 0 or w > 2400 or h > 3600:
        return None
    if len(raw) == 16 + expected_px:
        offset = 16
    elif len(raw) == 12 + expected_px:
        offset = 12
    else:
        return None
    SCREEN_W, SCREEN_H = int(w), int(h)
    img = Image.frombuffer("RGBA", (w, h), raw[offset:], "raw", "RGBA", 0, 1).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=76, optimize=False)
    return buf.getvalue()

def capture_loop():
    global LATEST_JPEG, LATEST_SEQ
    while True:
        try:
            idle_for = time.time() - LAST_ACTIVE
            if LATEST_JPEG is not None and idle_for > 25:
                time.sleep(0.35)
                continue
            jpg = capture_raw_jpeg()
            if jpg:
                with FRAME_LOCK:
                    LATEST_JPEG = jpg
                    LATEST_SEQ += 1
                    FRAME_LOCK.notify_all()
                time.sleep(0.02)
            else:
                time.sleep(0.3)
        except Exception:
            time.sleep(0.4)

def verify_stream_token(tok_str):
    if not BRIDGE_SECRET or not tok_str or "." not in tok_str:
        return False
    try:
        exp_s, sig = tok_str.strip().split(".", 1)
        exp_ms = int(exp_s)
        if exp_ms < int(time.time() * 1000):
            return False
        expected = hmac.new(BRIDGE_SECRET.encode("utf-8"), exp_s.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Sparkle-Bridge, X-Sparkle-Stream")

    def _send_json(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        if not BRIDGE_SECRET:
            return False
        direct = (self.headers.get("X-Sparkle-Bridge") or "").strip()
        if direct and hmac.compare_digest(direct, BRIDGE_SECRET):
            return True
        st_hdr = (self.headers.get("X-Sparkle-Stream") or "").strip()
        if verify_stream_token(st_hdr):
            return True
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        st_q = (qs.get("st") or [""])[0]
        if verify_stream_token(st_q):
            return True
        self._send_json(401, {"error": "Unauthorized Sparkle stream"})
        return False

    def do_OPTIONS(self):
        self.send_response(200)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/health":
            return self._send_json(200, {"ok": True})
        if not self._authed():
            return
        touch_activity()

        if path == "/status":
            c, out, _ = run_adb(["shell", "getprop", "sys.boot_completed"], timeout=6)
            booted = (c == 0 and out.strip() == "1")
            _, model, _ = run_adb(["shell", "getprop", "ro.product.model"], timeout=6)
            _, ver, _ = run_adb(["shell", "getprop", "ro.build.version.release"], timeout=6)
            return self._send_json(200, {
                "booted": booted,
                "model": model.strip() or "Google Pixel",
                "androidVersion": ver.strip() or "15",
                "width": SCREEN_W,
                "height": SCREEN_H,
            })

        if path == "/stream.mjpg":
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=sparkleframe")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            last_seq = -1
            try:
                while True:
                    touch_activity()
                    with FRAME_LOCK:
                        if LATEST_SEQ == last_seq or LATEST_JPEG is None:
                            FRAME_LOCK.wait(timeout=1.5)
                        jpg = LATEST_JPEG
                        seq = LATEST_SEQ
                    if not jpg:
                        continue
                    last_seq = seq
                    hdr = (
                        b"--sparkleframe\r\n"
                        b"Content-Type: image/jpeg\r\n"
                        + f"Content-Length: {len(jpg)}\r\n\r\n".encode("ascii")
                    )
                    self.wfile.write(hdr + jpg + b"\r\n")
                    self.wfile.flush()
            except Exception:
                return

        if path == "/frame.jpg" or path == "/screenshot":
            jpg = LATEST_JPEG or capture_raw_jpeg()
            if jpg:
                qs = urllib.parse.parse_qs(parsed.query)
                if path == "/frame.jpg" or (qs.get("fmt") or [""])[0] == "jpg":
                    self.send_response(200)
                    self._cors()
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(jpg)))
                    self.end_headers()
                    self.wfile.write(jpg)
                    return
                png_buf = io.BytesIO()
                Image.open(io.BytesIO(jpg)).save(png_buf, format="PNG")
                png = png_buf.getvalue()
                self.send_response(200)
                self._cors()
                self.send_header("Content-Type", "image/png")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(png)))
                self.end_headers()
                self.wfile.write(png)
                return
            c, png, err = run_adb(["exec-out", "screencap", "-p"], timeout=10, binary=True)
            if c != 0 or not png:
                return self._send_json(503, {"error": err or "Android screen booting"})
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
        touch_activity()
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(min(length, 1024 * 1024)) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = {}
        path = urllib.parse.urlparse(self.path).path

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
            elif target == "playstore":
                c, out, err = run_adb(["shell", "monkey", "-p", "com.android.vending", "-c", "android.intent.category.LAUNCHER", "1"])
            elif target == "chrome":
                c, out, err = run_adb(["shell", "monkey", "-p", "com.android.chrome", "-c", "android.intent.category.LAUNCHER", "1"])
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
    t = threading.Thread(target=capture_loop, daemon=True)
    t.start()
    ThreadingHTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
