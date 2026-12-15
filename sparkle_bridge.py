#!/usr/bin/env python3
import base64, hashlib, hmac, io, json, os, shlex, socket, struct, subprocess, threading, time, urllib.parse, urllib.request, zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from PIL import Image

BRIDGE_SECRET = os.environ.get("SPARKLE_BRIDGE_SECRET", "").strip()
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

FRAME_LOCK = threading.Condition()
LATEST_JPEG = None
LATEST_SEQ = 0
LAST_RAW_CRC = None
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

def adb_socket_exec(cmd):
    s = socket.create_connection(("127.0.0.1", 5037), timeout=4)
    try:
        def send_pkt(msg):
            b = msg.encode("ascii")
            s.sendall(f"{len(b):04x}".encode("ascii") + b)
            st = s.recv(4)
            if st != b"OKAY":
                raise RuntimeError("ADB status " + repr(st))
        send_pkt("host:transport-any")
        send_pkt(cmd)
        chunks = []
        while True:
            d = s.recv(65536)
            if not d:
                break
            chunks.append(d)
        return b"".join(chunks)
    finally:
        s.close()

class FastInputBridge:
    def __init__(self):
        self.lock = threading.Lock()
        self.monkey_sock = None
        self.shell_proc = None

    def _ensure_monkey(self):
        if self.monkey_sock is not None:
            return True
        try:
            run_adb(["forward", "tcp:1080", "tcp:1080"], timeout=4)
            # Check if monkey already listening, else start it detached inside Android
            try:
                s = socket.create_connection(("127.0.0.1", 1080), timeout=0.6)
                s.settimeout(1.5)
                self.monkey_sock = s
                return True
            except Exception:
                subprocess.Popen(
                    ["adb", "shell", "monkey", "--port", "1080"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                )
                for _ in range(15):
                    time.sleep(0.1)
                    try:
                        s = socket.create_connection(("127.0.0.1", 1080), timeout=0.6)
                        s.settimeout(1.5)
                        self.monkey_sock = s
                        return True
                    except Exception:
                        pass
        except Exception:
            pass
        self.monkey_sock = None
        return False

    def _send_monkey(self, line):
        with self.lock:
            if not self._ensure_monkey():
                return False
            try:
                self.monkey_sock.sendall((line + "\n").encode("ascii"))
                resp = self.monkey_sock.recv(256)
                if not resp or b"ERROR" in resp:
                    raise RuntimeError("Monkey err")
                return True
            except Exception:
                try:
                    self.monkey_sock.close()
                except Exception:
                    pass
                self.monkey_sock = None
                return False

    def shell_line(self, cmd_line):
        with self.lock:
            if self.shell_proc is None or self.shell_proc.poll() is not None:
                self.shell_proc = subprocess.Popen(
                    ["adb", "shell"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            try:
                self.shell_proc.stdin.write((cmd_line + "\n").encode("utf-8"))
                self.shell_proc.stdin.flush()
                return True
            except Exception:
                try:
                    self.shell_proc.kill()
                except Exception:
                    pass
                self.shell_proc = None
                return False

    def tap(self, x, y):
        x, y = int(x), int(y)
        if self._send_monkey(f"tap {x} {y}"):
            return True
        return self.shell_line(f"input tap {x} {y}")

    def down(self, x, y):
        return self._send_monkey(f"touch down {int(x)} {int(y)}")

    def move(self, x, y):
        return self._send_monkey(f"touch move {int(x)} {int(y)}")

    def up(self, x, y):
        return self._send_monkey(f"touch up {int(x)} {int(y)}")

    def swipe(self, x1, y1, x2, y2, ms):
        return self.shell_line(f"input swipe {int(x1)} {int(y1)} {int(x2)} {int(y2)} {int(ms)}")

    def key(self, code):
        return self.shell_line(f"input keyevent {int(code)}")

    def text(self, txt):
        safe = shlex.quote(str(txt).replace(" ", "%s"))
        return self.shell_line(f"input text {safe}")

INPUT_BRIDGE = FastInputBridge()

def capture_raw_jpeg(force=False):
    global SCREEN_W, SCREEN_H, LAST_RAW_CRC
    raw = None
    try:
        raw = adb_socket_exec("exec:screencap")
    except Exception:
        c, out, _ = run_adb(["exec-out", "screencap"], timeout=6, binary=True)
        if c == 0:
            raw = out
    if not raw or len(raw) < 16:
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
    crc = zlib.adler32(raw[offset:])
    if not force and crc == LAST_RAW_CRC and LATEST_JPEG is not None:
        return b"UNCHANGED"
    LAST_RAW_CRC = crc
    img = Image.frombuffer("RGBA", (w, h), raw[offset:], "raw", "RGBA", 0, 1).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=62, optimize=False)
    return buf.getvalue()

def capture_loop():
    global LATEST_JPEG, LATEST_SEQ
    while True:
        try:
            idle_for = time.time() - LAST_ACTIVE
            if LATEST_JPEG is not None and idle_for > 25:
                time.sleep(0.35)
                continue
            res = capture_raw_jpeg()
            if res == b"UNCHANGED":
                time.sleep(0.015)
                continue
            if res:
                with FRAME_LOCK:
                    LATEST_JPEG = res
                    LATEST_SEQ += 1
                    FRAME_LOCK.notify_all()
                time.sleep(0.005)
            else:
                time.sleep(0.25)
        except Exception:
            time.sleep(0.3)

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

def ws_send_frame(sock, lock, opcode, payload):
    n = len(payload)
    if n < 126:
        hdr = struct.pack("!BB", 0x80 | opcode, n)
    elif n < 65536:
        hdr = struct.pack("!BBH", 0x80 | opcode, 126, n)
    else:
        hdr = struct.pack("!BBQ", 0x80 | opcode, 127, n)
    with lock:
        sock.sendall(hdr + payload)

def recv_exact(rfile, n):
    chunks = []
    rem = n
    while rem > 0:
        d = rfile.read(rem)
        if not d:
            return None
        chunks.append(d)
        rem -= len(d)
    return b"".join(chunks)

def handle_ws_client(handler):
    key = (handler.headers.get("Sec-WebSocket-Key") or "").strip()
    if not key:
        return handler._send_json(400, {"error": "Missing WebSocket key"})
    accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    handler.send_response(101, "Switching Protocols")
    handler.send_header("Upgrade", "websocket")
    handler.send_header("Connection", "Upgrade")
    handler.send_header("Sec-WebSocket-Accept", accept)
    handler.end_headers()
    handler.wfile.flush()
    handler.close_connection = True

    sock = handler.connection
    write_lock = threading.Lock()
    ack_event = threading.Event()
    ack_event.set()
    stop_event = threading.Event()

    def sender():
        last_seq = -1
        while not stop_event.is_set():
            if not ack_event.wait(timeout=1.0):
                continue
            if stop_event.is_set():
                break
            with FRAME_LOCK:
                if LATEST_SEQ == last_seq or LATEST_JPEG is None:
                    FRAME_LOCK.wait(timeout=0.5)
                jpg = LATEST_JPEG
                seq = LATEST_SEQ
            if not jpg or seq == last_seq:
                continue
            ack_event.clear()
            last_seq = seq
            try:
                ws_send_frame(sock, write_lock, 0x2, jpg)
            except Exception:
                stop_event.set()
                break

    t = threading.Thread(target=sender, daemon=True)
    t.start()

    try:
        while not stop_event.is_set():
            h = recv_exact(handler.rfile, 2)
            if not h:
                break
            b1, b2 = h[0], h[1]
            op = b1 & 0x0F
            plen = b2 & 0x7F
            if plen == 126:
                ext = recv_exact(handler.rfile, 2)
                if not ext:
                    break
                plen = struct.unpack("!H", ext)[0]
            elif plen == 127:
                ext = recv_exact(handler.rfile, 8)
                if not ext:
                    break
                plen = struct.unpack("!Q", ext)[0]
            masked = bool(b2 & 0x80)
            mk = recv_exact(handler.rfile, 4) if masked else b""
            if masked and not mk:
                break
            if plen > 2 * 1024 * 1024:
                break
            data = recv_exact(handler.rfile, plen) if plen > 0 else b""
            if data is None:
                break
            if masked and plen > 0:
                data = bytes(b ^ mk[i & 3] for i, b in enumerate(data))
            if op == 0x8:
                break
            if op == 0x9:
                ws_send_frame(sock, write_lock, 0xA, data)
                continue
            if op in (0x1, 0x2):
                touch_activity()
                msg_s = data.decode("utf-8", "ignore")
                if msg_s == "A":
                    ack_event.set()
                    continue
                try:
                    cmd = json.loads(msg_s)
                    typ = cmd.get("t")
                    if typ == "tap":
                        INPUT_BRIDGE.tap(cmd["x"], cmd["y"])
                    elif typ == "down":
                        INPUT_BRIDGE.down(cmd["x"], cmd["y"])
                    elif typ == "move":
                        INPUT_BRIDGE.move(cmd["x"], cmd["y"])
                    elif typ == "up":
                        if not INPUT_BRIDGE.up(cmd["x"], cmd["y"]) and "sx" in cmd and "sy" in cmd:
                            INPUT_BRIDGE.swipe(cmd["sx"], cmd["sy"], cmd["x"], cmd["y"], cmd.get("ms", 200))
                    elif typ == "swipe":
                        INPUT_BRIDGE.swipe(cmd["x1"], cmd["y1"], cmd["x2"], cmd["y2"], cmd.get("ms", 200))
                    elif typ == "key":
                        INPUT_BRIDGE.key(cmd["code"])
                    elif typ == "text":
                        INPUT_BRIDGE.text(cmd.get("text", ""))
                except Exception:
                    pass
    except Exception:
        pass
    finally:
        stop_event.set()
        ack_event.set()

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

        if path == "/ws":
            return handle_ws_client(self)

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
            jpg = LATEST_JPEG or capture_raw_jpeg(force=True)
            if jpg and jpg != b"UNCHANGED":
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
            ok = INPUT_BRIDGE.tap(body.get("x", 0), body.get("y", 0))
            return self._send_json(200 if ok else 500, {"ok": ok})

        if path == "/input/swipe":
            ok = INPUT_BRIDGE.swipe(body.get("x1", 270), body.get("y1", 800), body.get("x2", 270), body.get("y2", 300), body.get("ms", 200))
            return self._send_json(200 if ok else 500, {"ok": ok})

        if path == "/input/key":
            ok = INPUT_BRIDGE.key(body.get("code", 3))
            return self._send_json(200 if ok else 500, {"ok": ok})

        if path == "/input/text":
            ok = INPUT_BRIDGE.text(body.get("text", ""))
            return self._send_json(200 if ok else 500, {"ok": ok})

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
