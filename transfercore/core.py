"""小狗传文件核心：局域网发现、加密 TCP 文件/文字传输、手机网页互传、历史。

只用 Python 标准库。安全原则：
- 设备间传输默认加密（X25519 + SHAKE 流 + HMAC，见 secure.py），
  身份指纹可核对/收藏；对方是旧版时才明文兼容并明确标注；
- 接收默认需确认（auto_receive 默认关），不静默接收陌生文件；
- 文件名清理 + 防路径穿越，保存目录内同名不覆盖；
- SHA-256 校验，断点续传保留 .part，断线自动重试续传；
- 手机网页带 PIN（默认生成 4 位，可关闭），扫码打开自动填 PIN。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import socket
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .secure import (Identity, SecureChannel, avatar_of, fingerprint_of,
                     load_or_create_identity, pretty_fingerprint, proof_tag,
                     session_keys, shared_secret)

APP = "puppy-transfer"
VERSION = "1.4.0"
DISCOVERY_PORT = 53318
TRANSFER_PORT = 53319
WEB_PORT = 53320
CHUNK = 256 * 1024


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def sanitize_filename(name: str) -> str:
    """去掉路径与危险字符，只保留文件名本身。"""
    name = str(name).replace("\\", "/").split("/")[-1].strip()
    name = re.sub(r'[\x00-\x1f<>:"|?*]', "_", name).strip(" .")
    if not name or name in (".", ".."):
        name = "未命名文件"
    return name[:200]


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[@-Z\\-_]")
def sanitize_remote_text(text: str, max_len: int = 100000) -> str:
    """学 LocalSend 1.19：远程文本进终端/界面前过滤 ANSI 转义与控制/双向字符，防终端注入与视觉欺骗。保留换行制表。"""
    text = _ANSI_RE.sub("", str(text))
    text = "".join(ch for ch in text if ch in "\n\t" or (ord(ch) >= 32 and ord(ch) != 127 and not (0x202a <= ord(ch) <= 0x202e or 0x2066 <= ord(ch) <= 0x2069)))
    return text[:max_len]

def device_short_code(fingerprint: str = "", ip: str = "") -> str:
    """学 LocalSend hashtag code：由指纹（无则 IP）派生稳定 #NNNN 短码，口头报码即可定位设备。"""
    seed = (fingerprint or ip or "").strip().lower()
    if not seed: return ""
    return "#" + f"{int(hashlib.sha256(seed.encode()).hexdigest()[:8], 16) % 10000:04d}"

def resolve_host(host: str, devices) -> str:
    """host 可为 IP、#短码或设备名（精确/包含）；短码/名字需先发现设备。找不到/多义抛 ValueError。"""
    h = str(host).strip()
    if not h.startswith("#") and all(ch.isdigit() or ch == "." for ch in h):
        return h
    matches = [d for d in devices if (h.startswith("#") and device_short_code(d.fingerprint, d.ip) == h)
               or (not h.startswith("#") and (d.name == h or h.lower() in d.name.lower()))]
    if not matches: raise ValueError(f"没找到设备 {h}：确认对方已打开小狗传文件且同一 Wi-Fi，或改用 IP")
    ips = {d.ip for d in matches}
    if len(ips) > 1: raise ValueError(f"{h} 对应多台设备（{', '.join(sorted(ips))}），请改用 IP")
    return matches[0].ip

class ConnectionLimiter:
    """学 LocalSend 1.19 限同时入站：每 IP 并发上限 + 窗口内新建连接上限，防资源耗尽。"""
    def __init__(self, max_concurrent: int = 4, max_per_window: int = 30, window: float = 60.0):
        self.max_concurrent, self.max_per_window, self.window = max_concurrent, max_per_window, window
        self._active: dict[str,int] = {}; self._recent: dict[str,list[float]] = {}; self._lock = threading.Lock()
    def acquire(self, ip: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        with self._lock:
            recent = [t for t in self._recent.get(ip, []) if now - t < self.window]
            if self._active.get(ip, 0) >= self.max_concurrent or len(recent) >= self.max_per_window:
                self._recent[ip] = recent; return False
            recent.append(now); self._recent[ip] = recent
            self._active[ip] = self._active.get(ip, 0) + 1; return True
    def release(self, ip: str) -> None:
        with self._lock:
            if self._active.get(ip, 0) > 0: self._active[ip] -= 1

def diagnose_network(transfer_port: int = TRANSFER_PORT, discovery_port: int = DISCOVERY_PORT,
                     web_port: int = WEB_PORT) -> dict:
    """学 LocalSend 1.19 防火墙诊断：本机 IP、三端口可否监听、广播可否发出，给出人话建议。"""
    checks = []
    for label, port, proto in (("发现 UDP", discovery_port, "udp"), ("传输 TCP", transfer_port, "tcp"), ("手机网页 TCP", web_port, "tcp")):
        ok, detail = True, "可监听"
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if proto=="udp" else socket.SOCK_STREAM)
        try:
            if proto=="tcp": s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("", port))
            if proto=="tcp": s.listen(1)
        except OSError as e:
            ok, detail = False, f"监听失败（可能已被本软件另一实例占用或被防火墙/权限拦）：{e}"
        finally: s.close()
        checks.append({"label": label, "port": port, "ok": ok, "detail": detail})
    bcast_ok = True
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(b"puppy-transfer-diagnose", ("255.255.255.255", discovery_port))
    except OSError: bcast_ok = False
    finally: s.close()
    tips = []
    if not all(x["ok"] for x in checks): tips.append("端口被占多半是已开着一个小狗传文件；否则在系统防火墙放行本软件入站")
    if not bcast_ok: tips.append("广播发不出：检查 Wi-Fi 是否连上、路由器 AP 隔离是否开启")
    tips.append("对方找不到你时：同一 Wi-Fi、关 AP 隔离、用 discover --scan 扫子网、或直接用 IP/#短码发送")
    return {"local_ip": local_ip(), "hostname": socket.gethostname(), "checks": checks,
            "broadcast_ok": bcast_ok, "tips": tips}


def unique_path(directory: Path, name: str) -> Path:
    directory = Path(directory)
    candidate = directory / name
    if not candidate.exists():
        return candidate
    stem, suffix = candidate.stem, candidate.suffix
    for i in range(1, 10000):
        candidate = directory / f"{stem} ({i}){suffix}"
        if not candidate.exists():
            return candidate
    raise FileExistsError(f"同名文件太多：{name}")


def sha256_file(path: Path, progress=None) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
            if progress:
                progress(len(chunk))
    return h.hexdigest()


def local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def default_save_dir() -> Path:
    downloads = Path.home() / "Downloads" / "小狗传文件"
    return downloads


def default_history_path() -> Path:
    base = Path.home() / ".puppy-transfer"
    return base / "history.json"


def default_settings_path() -> Path:
    return Path.home() / ".puppy-transfer" / "settings.json"


class Settings:
    """本地设置持久化：昵称、保存目录、主题、自动接收、收藏、最近设备。"""

    DEFAULTS = {"nickname": "", "save_dir": "", "theme": "light",
                "auto_receive": False, "auto_mode": "never",
                "favorites": [], "recent": [],
                "rate_limit_kbps": 0, "group": "", "notify": True,
                "clipboard_sync": False, "folder_sync": True}

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else default_settings_path()
        self.data = dict(self.DEFAULTS)
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                self.data.update({k: v for k, v in loaded.items()
                                  if k in self.DEFAULTS})
        except (OSError, ValueError):
            pass

    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value) -> None:
        self.data[key] = value
        self.save()

    def favorites(self) -> list[dict]:
        favs = self.data.get("favorites") or []
        return favs if isinstance(favs, list) else []

    def is_favorite(self, fingerprint: str) -> bool:
        return bool(fingerprint) and any(
            f.get("fingerprint") == fingerprint for f in self.favorites())

    def toggle_favorite(self, fingerprint: str, name: str = "",
                        avatar: str = "🐶") -> bool:
        """收藏/取消收藏，返回操作后是否收藏。"""
        favs = self.favorites()
        if self.is_favorite(fingerprint):
            favs = [f for f in favs
                    if f.get("fingerprint") != fingerprint]
            self.data["favorites"] = favs
            self.save()
            return False
        favs.insert(0, {"fingerprint": fingerprint, "name": name,
                        "avatar": avatar})
        self.data["favorites"] = favs[:50]
        self.save()
        return True

    def trusted_fingerprints(self) -> set[str]:
        return {f.get("fingerprint", "") for f in self.favorites()} - {""}

    def remember_recent(self, ip: str, port: int, name: str = "",
                        fingerprint: str = "") -> None:
        recent = [r for r in (self.data.get("recent") or [])
                  if not (r.get("ip") == ip and r.get("port") == port)]
        recent.insert(0, {"ip": ip, "port": port, "name": name,
                          "fingerprint": fingerprint})
        self.data["recent"] = recent[:10]
        self.save()

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.data, ensure_ascii=False,
                                            indent=1), encoding="utf-8")
        except OSError:
            pass


class SpeedMeter:
    """速度平滑（EMA）+ 剩余时间估计 + 速度采样（画曲线用）。"""

    def __init__(self):
        self._last_time = None
        self._last_done = 0
        self.speed = 0.0
        self.samples: list[tuple[float, float]] = []

    def update(self, done: int) -> float:
        now = time.time()
        if self._last_time is not None and now > self._last_time:
            instant = max(done - self._last_done, 0) / (now - self._last_time)
            self.speed = instant if self.speed == 0 else \
                0.7 * self.speed + 0.3 * instant
            self.samples.append((now, self.speed))
            self.samples = self.samples[-120:]
        self._last_time, self._last_done = now, done
        return self.speed

    def eta(self, done: int, total: int) -> float:
        if self.speed <= 0 or done >= total:
            return 0.0
        return (total - done) / self.speed


def format_eta(seconds: float) -> str:
    if seconds <= 0:
        return ""
    if seconds < 60:
        return f"约 {int(seconds) + 1} 秒"
    if seconds < 3600:
        return f"约 {int(seconds // 60)} 分 {int(seconds % 60)} 秒"
    return f"约 {seconds / 3600:.1f} 小时"


class RateLimiter:
    """令牌桶限速（学 Syncthing/Resilio 带宽限制）：大文件不占满 Wi-Fi。

    bytes_per_sec<=0 表示不限速。wait(n) 在发送 n 字节前调用，
    按累计字节与起始时间节流；cancel 置位时尽快返回 False。
    """

    def __init__(self, bytes_per_sec: float = 0):
        self.rate = float(bytes_per_sec or 0)
        self._start = None
        self._sent = 0

    def wait(self, n: int, cancel=None) -> bool:
        if self.rate <= 0:
            return True
        now = time.monotonic()
        if self._start is None:
            self._start, self._sent = now, 0
        self._sent += n
        target = self._start + self._sent / self.rate
        while True:
            delay = target - time.monotonic()
            if delay <= 0:
                return True
            if cancel is not None and cancel.is_set():
                return False
            time.sleep(min(delay, 0.2))


def is_url(text: str) -> bool:
    text = (text or "").strip()
    return text.startswith(("http://", "https://")) and " " not in text \
        and len(text) < 2048


class ClipboardSyncState:
    """剪贴板同步防回环（学 KDE Connect）：自己刚收到/发出的不再转发。"""

    def __init__(self):
        self._last = ""

    def note_received(self, text: str) -> None:
        self._last = text or ""

    def should_send(self, text: str) -> bool:
        text = text or ""
        if not text.strip() or text == self._last:
            return False
        self._last = text
        return True


def notify_desktop(title: str, body: str, runner=None) -> bool:
    """传输完成桌面通知（尽力而为）：Linux notify-send / macOS osascript /
    Windows PowerShell toast。失败返回 False，不影响传输本身。"""
    import shutil
    import subprocess
    import sys
    try:
        if runner is not None:
            runner(title, body)
            return True
        if sys.platform.startswith("win"):
            script = (
                "[Windows.UI.Notifications.ToastNotificationManager,"
                "Windows.UI.Notifications,ContentType=WindowsRuntime]>$null;"
                "$t=[Windows.UI.Notifications.ToastNotificationManager]::"
                "GetTemplateContent(0);"
                f"$t.GetElementsByTagName('text')[0].InnerText='{body}';"
                "[Windows.UI.Notifications.ToastNotificationManager]::"
                "CreateToastNotifier('小狗传文件').Show("
                "[Windows.UI.Notifications.ToastNotification]::new($t))")
            subprocess.Popen(["powershell", "-NoProfile", "-Command", script],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        elif sys.platform == "darwin":
            esc = body.replace('"', "'")
            subprocess.Popen(
                ["osascript", "-e",
                 f'display notification "{esc}" with title "{title}"'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif shutil.which("notify-send"):
            subprocess.Popen(["notify-send", title, body],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        else:
            return False
        return True
    except (OSError, ValueError):
        return False


_FILE_ICONS = {".jpg": "🖼", ".jpeg": "🖼", ".png": "🖼", ".gif": "🖼",
               ".webp": "🖼", ".mp4": "🎬", ".mov": "🎬", ".mkv": "🎬",
               ".mp3": "🎵", ".wav": "🎵", ".flac": "🎵", ".zip": "🗜",
               ".rar": "🗜", ".7z": "🗜", ".pdf": "📕", ".doc": "📄",
               ".docx": "📄", ".xls": "📊", ".xlsx": "📊", ".ppt": "📽",
               ".pptx": "📽", ".txt": "📝", ".md": "📝", ".apk": "📱",
               ".exe": "⚙", ".dmg": "⚙"}


def file_icon(name: str) -> str:
    return _FILE_ICONS.get(Path(name).suffix.lower(), "📄")


def image_info(data: bytes) -> dict | None:
    """从文件头解析图片格式与尺寸（PNG/JPEG/GIF/BMP/WebP），不解码。"""
    try:
        if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
            w = int.from_bytes(data[16:20], "big")
            h = int.from_bytes(data[20:24], "big")
            return {"format": "PNG", "width": w, "height": h}
        if data[:6] in (b"GIF87a", b"GIF89a") and len(data) >= 10:
            return {"format": "GIF",
                    "width": int.from_bytes(data[6:8], "little"),
                    "height": int.from_bytes(data[8:10], "little")}
        if data[:2] == b"BM" and len(data) >= 26:
            return {"format": "BMP",
                    "width": int.from_bytes(data[18:22], "little",
                                            signed=True),
                    "height": abs(int.from_bytes(data[22:26], "little",
                                                  signed=True))}
        if data[:4] == b"RIFF" and data[8:12] == b"WEBP" \
                and data[12:16] == b"VP8X" and len(data) >= 30:
            return {"format": "WebP",
                    "width": int.from_bytes(data[24:27], "little") + 1,
                    "height": int.from_bytes(data[27:30], "little") + 1}
        if data[:2] == b"\xff\xd8":
            i = 2
            while i + 9 < len(data):
                if data[i] != 0xFF:
                    i += 1
                    continue
                marker = data[i + 1]
                if marker in (0xC0, 0xC1, 0xC2):
                    return {"format": "JPEG",
                            "height": int.from_bytes(data[i + 5:i + 7],
                                                      "big"),
                            "width": int.from_bytes(data[i + 7:i + 9],
                                                     "big")}
                length = int.from_bytes(data[i + 2:i + 4], "big")
                i += 2 + length
    except (IndexError, ValueError):
        return None
    return None


def image_info_of_file(path: Path) -> dict | None:
    try:
        with open(path, "rb") as f:
            return image_info(f.read(65536))
    except OSError:
        return None


def parse_drop_paths(data: str) -> list[str]:
    """解析拖拽事件的路径串（tkdnd 格式：{带空格的路径} 普通路径）。"""
    paths, i = [], 0
    data = data.strip()
    while i < len(data):
        if data[i] in " \t\r\n":
            i += 1
        elif data[i] == "{":
            j = data.find("}", i)
            if j < 0:
                break
            paths.append(data[i + 1:j])
            i = j + 1
        else:
            j = i
            while j < len(data) and data[j] not in " \t\r\n":
                j += 1
            paths.append(data[i:j])
            i = j
    return [p for p in paths if p]


def save_clipboard_image(dest_dir: Path) -> Path | None:
    """尽力把系统剪贴板图片存成 PNG（各平台外部小工具），失败返回 None。

    Windows 用 PowerShell，macOS 用 pngpaste（需自装），
    Linux 用 xclip/wl-paste。都没有时返回 None，界面给出明确提示。
    """
    import shutil
    import subprocess
    import sys
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = unique_path(dest_dir, "剪贴板图片.png")
    try:
        if sys.platform.startswith("win"):
            script = ("Add-Type -AssemblyName System.Windows.Forms;"
                      "$img=[System.Windows.Forms.Clipboard]::GetImage();"
                      f"if($img){{$img.Save('{dest}')}}")
            subprocess.run(["powershell", "-NoProfile", "-Command", script],
                           timeout=15, capture_output=True)
        elif sys.platform == "darwin" and shutil.which("pngpaste"):
            subprocess.run(["pngpaste", str(dest)], timeout=15,
                           capture_output=True)
        elif shutil.which("wl-paste"):
            with open(dest, "wb") as out:
                subprocess.run(["wl-paste", "--type", "image/png"],
                               timeout=15, stdout=out,
                               stderr=subprocess.DEVNULL)
        elif shutil.which("xclip"):
            with open(dest, "wb") as out:
                subprocess.run(["xclip", "-selection", "clipboard", "-t",
                                "image/png", "-o"], timeout=15, stdout=out,
                               stderr=subprocess.DEVNULL)
        else:
            return None
    except (OSError, subprocess.SubprocessError):
        return None
    if dest.exists() and dest.stat().st_size > 0 \
            and image_info_of_file(dest):
        return dest
    dest.unlink(missing_ok=True)
    return None


class History:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else default_history_path()
        self._lock = threading.Lock()

    def load(self) -> list[dict]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def clear(self) -> None:
        with self._lock:
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                pass

    def stats(self) -> dict:
        """历史统计：总次数/字节、按方向、常联系设备（学 Syncthing 状态页）。"""
        items = self.load()
        by_direction: dict[str, dict] = {}
        peers: dict[str, int] = {}
        total_bytes = 0
        for item in items:
            size = int(item.get("size") or 0)
            total_bytes += size
            direction = str(item.get("direction") or "其他")
            bucket = by_direction.setdefault(
                direction, {"count": 0, "bytes": 0})
            bucket["count"] += 1
            bucket["bytes"] += size
            peer = str(item.get("peer") or "")
            if peer:
                peers[peer] = peers.get(peer, 0) + 1
        top_peers = sorted(peers.items(), key=lambda kv: -kv[1])[:5]
        return {"count": len(items), "bytes": total_bytes,
                "by_direction": by_direction,
                "top_peers": [{"peer": p, "count": c} for p, c in top_peers]}

    def search(self, keyword: str) -> list[dict]:
        keyword = keyword.strip().lower()
        items = self.load()
        if not keyword:
            return items
        return [i for i in items if keyword in json.dumps(
            i, ensure_ascii=False).lower()]

    def add(self, entry: dict) -> None:
        with self._lock:
            items = self.load()
            entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), **entry}
            items.insert(0, entry)
            items = items[:200]
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text(
                    json.dumps(items, ensure_ascii=False, indent=1),
                    encoding="utf-8")
            except OSError:
                pass


def _send_json(sock: socket.socket, obj: dict) -> None:
    sock.sendall((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))


def _recv_json(f) -> dict:
    line = f.readline(1024 * 1024)
    if not line:
        raise ConnectionError("对方断开了连接")
    return json.loads(line.decode("utf-8"))


def _recv_line_sock(sock: socket.socket, limit: int = 65536) -> bytes:
    """逐字节读一行 JSON（不预读，避免缓冲吞掉后续加密帧）。"""
    buf = bytearray()
    while len(buf) < limit:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("对方断开了连接")
        if chunk == b"\n":
            return bytes(buf)
        buf += chunk
    raise ConnectionError("请求太长")


class PlainChannel:
    """明文通道（兼容 v1.0 旧版），接口与 SecureChannel 一致。"""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self._buffer = bytearray()

    def send_json(self, obj: dict) -> None:
        _send_json(self.sock, obj)

    def recv_json(self) -> dict:
        return json.loads(_recv_line_sock(self.sock, 1024 * 1024)
                          .decode("utf-8"))

    def send_bytes(self, data: bytes) -> None:
        self.sock.sendall(data)

    def recv_bytes(self, n: int) -> bytes:
        while len(self._buffer) < n:
            chunk = self.sock.recv(max(256 * 1024, n - len(self._buffer)))
            if not chunk:
                raise ConnectionError("传输中断，对方断开了连接")
            self._buffer += chunk
        out = bytes(self._buffer[:n])
        del self._buffer[:n]
        return out


@dataclass
class Device:
    name: str
    ip: str
    port: int
    device_id: str = ""
    fingerprint: str = ""
    avatar: str = "🐶"
    version: str = ""
    last_seen: float = field(default_factory=time.time)

    @property
    def label(self) -> str:
        return f"{self.avatar} {self.name}"

    @property
    def short_code(self) -> str:
        return device_short_code(self.fingerprint, self.ip)


class Discovery:
    """UDP 广播发现：周期广播自己，同时监听别人。"""

    def __init__(self, name: str, transfer_port: int,
                 discovery_port: int = DISCOVERY_PORT, device_id: str = "",
                 identity: Identity | None = None, group: str = ""):
        self.name = name
        self.group = group or ""  # 群组码（学 Warpinator）：只看同组设备
        self.transfer_port = transfer_port
        self.discovery_port = discovery_port
        self.identity = identity
        self.device_id = device_id or (
            identity.fingerprint if identity else uuid.uuid4().hex[:12])
        self.devices: dict[str, Device] = {}
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def _payload(self) -> bytes:
        fp = self.identity.fingerprint if self.identity else ""
        return json.dumps({
            "app": APP, "name": self.name, "port": self.transfer_port,
            "id": self.device_id, "fingerprint": fp,
            "avatar": avatar_of(fp) if fp else "🐶", "version": VERSION,
            "group": self.group,
        }).encode("utf-8")

    def start(self) -> None:
        for target in (self._listen, self._announce):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()

    def _announce(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        while not self._stop.is_set():
            for target in ("255.255.255.255", "127.0.0.1"):
                try:
                    sock.sendto(self._payload(),
                                (target, self.discovery_port))
                except OSError:
                    pass
            self._stop.wait(3)
        sock.close()

    def _listen(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("", self.discovery_port))
        except OSError:
            return
        sock.settimeout(1)
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except (socket.timeout, OSError):
                continue
            try:
                msg = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if msg.get("app") != APP or msg.get("id") == self.device_id:
                continue
            if self.group and str(msg.get("group") or "") != self.group:
                continue  # 不同群组不显示（探针也不回）
            if not msg.get("port"):
                # 发现探针：单播回复自己，让对方立刻看到
                try:
                    sock.sendto(self._payload(), addr)
                except OSError:
                    pass
                continue
            fp = str(msg.get("fingerprint") or "")
            dev = Device(name=str(msg.get("name") or addr[0]), ip=addr[0],
                         port=int(msg.get("port") or TRANSFER_PORT),
                         device_id=str(msg.get("id") or ""),
                         fingerprint=fp,
                         avatar=str(msg.get("avatar") or avatar_of(fp)),
                         version=str(msg.get("version") or ""))
            self.devices[dev.device_id or dev.ip] = dev
        sock.close()

    def list_devices(self, max_age: float = 12) -> list[Device]:
        now = time.time()
        return sorted(
            (d for d in self.devices.values() if now - d.last_seen <= max_age),
            key=lambda d: d.name)


def discover_once(timeout: float = 4,
                  discovery_port: int = DISCOVERY_PORT) -> list[Device]:
    """只监听一小段时间，返回发现的设备（CLI 用）。"""
    found: dict[str, Device] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    # 绑临时端口收单播回复，避免和本机已运行实例抢发现端口
    sock.bind(("", 0))
    sock.settimeout(0.5)
    # 主动喊一嗓子，让对方下一轮广播时我们能听到（对方周期 3 秒）
    probe = json.dumps({"app": APP, "name": "发现中", "port": 0,
                        "id": "probe-" + uuid.uuid4().hex[:8]}).encode()
    for target in ("255.255.255.255", "127.0.0.1"):
        try:
            sock.sendto(probe, (target, discovery_port))
        except OSError:
            pass
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            data, addr = sock.recvfrom(65535)
        except (socket.timeout, OSError):
            continue
        try:
            msg = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if msg.get("app") != APP or not msg.get("port"):
            continue
        fp = str(msg.get("fingerprint") or "")
        dev = Device(name=str(msg.get("name") or addr[0]), ip=addr[0],
                     port=int(msg["port"]),
                     device_id=str(msg.get("id") or ""), fingerprint=fp,
                     avatar=str(msg.get("avatar") or avatar_of(fp)),
                     version=str(msg.get("version") or ""))
        found[dev.device_id or dev.ip] = dev
    sock.close()
    return sorted(found.values(), key=lambda d: d.name)


DEFAULT_IGNORE = (".DS_Store", "Thumbs.db", "*.part", "*.uploading")


def build_manifest(root: Path, ignore: tuple = ()) -> list[dict]:
    """文件夹清单（增量同步用）：相对路径+大小+SHA-256。

    忽略规则：参数 glob + 根目录 .puppyignore（每行一个 glob，# 注释），
    学 Syncthing/croc 的排除规则；默认跳过系统垃圾与未完成文件。
    """
    import fnmatch
    root = Path(root)
    patterns = list(DEFAULT_IGNORE) + list(ignore)
    ignore_file = root / ".puppyignore"
    if ignore_file.is_file():
        try:
            for line in ignore_file.read_text(
                    encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.append(line)
        except OSError:
            pass
    entries = []
    for item in sorted(root.rglob("*")):
        if not item.is_file() or item == ignore_file:
            continue
        rel = item.relative_to(root).as_posix()
        if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(item.name, pat)
               for pat in patterns):
            continue
        entries.append({"path": rel, "size": item.stat().st_size,
                        "sha256": sha256_file(item)})
    return entries


def safe_rel_path(rel: str) -> Path | None:
    """校验同步相对路径：拒绝绝对路径/.. /空段，逐段清理文件名。"""
    rel = str(rel or "").replace("\\", "/").strip("/")
    if not rel:
        return None
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return Path(*[sanitize_filename(part) for part in parts])


@dataclass
class TransferResult:
    ok: bool
    message: str
    path: str = ""
    size: int = 0
    sha256: str = ""
    encrypted: bool = False
    attempts: int = 1


class Receiver:
    """TCP 接收服务：文件（确认/校验/续传/不覆盖）与文字。"""

    def __init__(self, save_dir: Path, name: str = "小狗传文件",
                 port: int = TRANSFER_PORT, auto_receive: bool = False,
                 confirm=None, on_text=None, on_progress=None,
                 history: History | None = None,
                 identity: Identity | None = None,
                 auto_mode: str = "never",
                 trusted_fingerprints: set[str] | None = None,
                 on_file=None):
        self.save_dir = Path(save_dir)
        self.name = name
        self.port = port
        self.identity = identity or Identity()
        # 自动接收三档：never 每次确认 / favorites 仅收藏 / all 全部
        self.auto_mode = "all" if auto_receive else auto_mode
        self._auto_receive = auto_receive
        self.trusted_fingerprints = trusted_fingerprints or set()
        self.on_file = on_file  # (final_path, info) -> None
        self._accept_until = 0.0
        self._accept_fingerprint = ""
        self.confirm = confirm
        self.on_text = on_text
        self.on_progress = on_progress
        self.history = history
        self._server: socket.socket | None = None
        self._stop = threading.Event()
        self.texts: list[dict] = []
        self.limiter = ConnectionLimiter()

    @property
    def auto_receive(self) -> bool:
        return self.auto_mode == "all"

    @auto_receive.setter
    def auto_receive(self, value: bool) -> None:
        self._auto_receive = value
        if value:
            self.auto_mode = "all"
        elif self.auto_mode == "all":
            self.auto_mode = "never"

    def accept_batch(self, fingerprint: str, seconds: float = 120) -> None:
        """本批全部接受：接下来 seconds 秒内同一设备不再弹窗。"""
        self._accept_fingerprint = fingerprint
        self._accept_until = time.time() + seconds

    def _should_auto_accept(self, peer: dict) -> bool:
        if self.auto_mode == "all":
            return True
        fp = peer.get("fingerprint", "")
        if not fp or not peer.get("verified"):
            return False
        if self.auto_mode == "favorites" \
                and fp in self.trusted_fingerprints:
            return True
        return fp == self._accept_fingerprint \
            and time.time() < self._accept_until

    def start(self) -> int:
        self.save_dir.mkdir(parents=True, exist_ok=True)
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("", self.port))
        self._server.listen(8)
        self._server.settimeout(1)
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self._server:
            try:
                self._server.close()
            except OSError:
                pass

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._server.accept()
            except (socket.timeout, OSError):
                continue
            if not self.limiter.acquire(addr[0]):
                try: _send_json(conn, {"ok": False, "error": "连接太频繁，请稍后再试"})
                except OSError: pass
                conn.close(); continue
            threading.Thread(target=self._handle_limited, args=(conn, addr),
                             daemon=True).start()

    def _handle_limited(self, conn, addr) -> None:
        try: self._handle(conn, addr)
        finally: self.limiter.release(addr[0])

    def _handshake(self, conn, hello: dict):
        """加密握手：临时密钥前向保密 + 双向身份证明。返回 (通道, 对方信息)。"""
        peer_eph = bytes.fromhex(str(hello.get("eph") or ""))
        peer_id = bytes.fromhex(str(hello.get("id_pub") or ""))
        if len(peer_eph) != 32 or len(peer_id) != 32:
            raise ConnectionError("对方握手信息不对")
        my_eph_priv = secrets.token_bytes(32)
        from .secure import x25519
        my_eph_pub = x25519(my_eph_priv)
        transcript = (peer_eph + my_eph_pub + peer_id
                      + self.identity.public)
        proof = proof_tag(shared_secret(self.identity.private, peer_eph),
                          b"receiver", transcript)
        _send_json(conn, {"ok": True, "enc": 1, "eph": my_eph_pub.hex(),
                          "id_pub": self.identity.public.hex(),
                          "name": self.name,
                          "fingerprint": self.identity.fingerprint,
                          "avatar": self.identity.avatar,
                          "version": VERSION, "proof": proof})
        shared = shared_secret(my_eph_priv, peer_eph)
        channel = SecureChannel(conn, *session_keys(shared, transcript,
                                                    initiator=False))
        auth = channel.recv_json()
        expect = proof_tag(shared_secret(my_eph_priv, peer_id),
                           b"sender", transcript)
        if auth.get("type") != "auth" or not secrets.compare_digest(
                str(auth.get("proof") or ""), expect):
            raise ConnectionError("对方身份验证失败，已断开")
        peer = {"name": str(hello.get("from") or ""),
                "fingerprint": fingerprint_of(peer_id),
                "avatar": avatar_of(fingerprint_of(peer_id)),
                "encrypted": True, "verified": True}
        return channel, peer

    def _handle(self, conn: socket.socket, addr) -> None:
        channel = None
        try:
            first = json.loads(_recv_line_sock(conn).decode("utf-8"))
            if first.get("type") == "ping":
                _send_json(conn, {"app": APP, "name": self.name,
                                  "port": self.port, "version": VERSION,
                                  "fingerprint": self.identity.fingerprint,
                                  "avatar": self.identity.avatar})
                return
            if first.get("type") == "hello" and first.get("enc"):
                channel, peer = self._handshake(conn, first)
                msg = channel.recv_json()
            else:
                channel = PlainChannel(conn)
                msg = first
                peer = {"name": str(first.get("from") or addr[0]),
                        "fingerprint": "", "avatar": "🐶",
                        "encrypted": False, "verified": False}
            if msg.get("type") == "text":
                text = sanitize_remote_text(str(msg.get("text") or ""))
                sender = sanitize_remote_text(str(msg.get("from") or peer["name"] or addr[0]), 80)
                self.texts.append({"text": text, "from": sender,
                                   "fingerprint": peer["fingerprint"],
                                   "encrypted": peer["encrypted"]})
                if self.on_text:
                    self.on_text(text, sender)
                if self.history:
                    self.history.add({"kind": "文字", "direction": "收到",
                                      "peer": sender, "detail": text[:80],
                                      "encrypted": peer["encrypted"]})
                channel.send_json({"ok": True, "message": "已收到文字"})
            elif msg.get("type") == "file":
                self._receive_file(channel, msg, addr, peer)
            elif msg.get("type") == "folder_sync":
                self._receive_folder_sync(channel, msg, addr, peer)
            else:
                channel.send_json({"ok": False, "message": "不认识的请求"})
        except Exception as exc:  # noqa: BLE001 - 不能让单个连接弄崩服务
            try:
                if channel is not None:
                    channel.send_json({"ok": False,
                                       "message": f"接收失败：{exc}"})
                else:
                    _send_json(conn, {"ok": False,
                                      "message": f"接收失败：{exc}"})
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _receive_file(self, channel, msg, addr, peer=None) -> None:
        peer = peer or {}
        name = sanitize_filename(msg.get("name") or "未命名文件")
        size = int(msg.get("size") or 0)
        sha = str(msg.get("sha256") or "")
        sender = str(msg.get("from") or addr[0])
        if size < 0:
            channel.send_json({"ok": False, "message": "文件大小不对"})
            return
        info = {"name": name, "size": size, "from": sender, "ip": addr[0],
                "fingerprint": peer.get("fingerprint", ""),
                "avatar": peer.get("avatar", "🐶"),
                "encrypted": bool(peer.get("encrypted")),
                "verified": bool(peer.get("verified")),
                "icon": file_icon(name),
                "image": msg.get("image")}
        accepted = self._should_auto_accept(peer) or (
            self.confirm(info) if self.confirm else False)
        if not accepted:
            channel.send_json({"ok": False, "message": "对方拒绝接收"})
            if self.history:
                self.history.add({"kind": "文件", "direction": "拒绝",
                                  "peer": sender, "detail": name,
                                  "size": size})
            return
        # 断点续传：同名 .part 且校验值一致就从已有大小接着收
        part = self.save_dir / (name + ".part")
        meta_path = self.save_dir / (name + ".part.json")
        offset = 0
        if part.exists() and meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if meta.get("sha256") == sha and meta.get("size") == size:
                    offset = min(part.stat().st_size, size)
            except (OSError, ValueError):
                offset = 0
        if offset == 0 and part.exists():
            part.unlink(missing_ok=True)
        meta_path.write_text(json.dumps(
            {"name": name, "size": size, "sha256": sha}), encoding="utf-8")
        channel.send_json({"ok": True, "offset": offset,
                           "message": "开始接收" if offset == 0
                           else f"断点续传，从 {human_size(offset)} 继续"})
        done = offset
        h = hashlib.sha256()
        if offset:
            with open(part, "rb") as pf:
                while True:
                    chunk = pf.read(CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
        remaining = size - offset
        with open(part, "ab" if offset else "wb") as out:
            while remaining > 0:
                chunk = channel.recv_bytes(min(CHUNK, remaining))
                if not chunk:
                    raise ConnectionError(
                        f"传输中断，已收到 {human_size(done)} / "
                        f"{human_size(size)}，重新发送可断点续传")
                out.write(chunk)
                h.update(chunk)
                done += len(chunk)
                remaining -= len(chunk)
                if self.on_progress:
                    self.on_progress(done, size, name)
        digest = h.hexdigest()
        if sha and digest != sha:
            channel.send_json({"ok": False,
                               "message": "校验不一致，文件可能损坏，请重发"})
            if self.history:
                self.history.add({"kind": "文件", "direction": "校验失败",
                                  "peer": sender, "detail": name,
                                  "size": size})
            return
        final = unique_path(self.save_dir, name)
        os.replace(part, final)
        meta_path.unlink(missing_ok=True)
        if self.history:
            self.history.add({"kind": "文件", "direction": "收到",
                              "peer": sender, "detail": final.name,
                              "size": size, "path": str(final),
                              "encrypted": bool(peer.get("encrypted"))})
        if self.on_file:
            try:
                self.on_file(final, info)
            except Exception:  # noqa: BLE001 - 回调不能弄崩接收
                pass
        channel.send_json({"ok": True, "message": f"已保存到 {final}",
                           "path": str(final), "sha256": digest})


    def _receive_folder_sync(self, channel, msg, addr, peer=None) -> None:
        """文件夹增量同步接收：比对清单，只收缺失/变化的文件，保留结构。

        学 Syncthing/LocalSend：同名文件夹复用（增量），不删对方多余文件
        （单向推送，不是镜像删除，避免误删）。
        """
        peer = peer or {}
        folder = sanitize_filename(msg.get("name") or "同步文件夹")
        entries = msg.get("entries") or []
        sender = str(msg.get("from") or addr[0])
        clean = []
        for entry in entries[:20000]:
            rel = safe_rel_path(str(entry.get("path") or ""))
            if rel is None:
                continue
            clean.append({"rel": rel, "path": rel.as_posix(),
                          "size": max(int(entry.get("size") or 0), 0),
                          "sha256": str(entry.get("sha256") or "")})
        total = sum(e["size"] for e in clean)
        info = {"name": f"📁 {folder}（{len(clean)} 个文件）", "size": total,
                "from": sender, "ip": addr[0],
                "fingerprint": peer.get("fingerprint", ""),
                "avatar": peer.get("avatar", "🐶"),
                "encrypted": bool(peer.get("encrypted")),
                "verified": bool(peer.get("verified")),
                "icon": "📁", "image": None, "folder_sync": True}
        accepted = self._should_auto_accept(peer) or (
            self.confirm(info) if self.confirm else False)
        if not accepted:
            channel.send_json({"ok": False, "message": "对方拒绝接收"})
            return
        dest_root = self.save_dir / folder
        if dest_root.exists() and not dest_root.is_dir():
            dest_root = unique_path(self.save_dir, folder)
        dest_root.mkdir(parents=True, exist_ok=True)
        needed, skipped = [], 0
        for entry in clean:
            target = dest_root / entry["rel"]
            if target.is_file() and entry["sha256"] \
                    and target.stat().st_size == entry["size"] \
                    and sha256_file(target) == entry["sha256"]:
                skipped += 1
            else:
                needed.append(entry)
        channel.send_json({"ok": True, "needed": [e["path"] for e in needed],
                           "skipped": skipped,
                           "message": f"需传 {len(needed)} 个，"
                                      f"跳过未变化 {skipped} 个"})
        by_path = {e["path"]: e for e in needed}
        need_bytes = sum(e["size"] for e in needed)
        done_bytes, received = 0, 0
        while True:
            head = channel.recv_json()
            if head.get("type") == "sync_done":
                break
            if head.get("type") != "sync_file":
                raise ConnectionError("同步协议不对")
            entry = by_path.get(str(head.get("path") or ""))
            if entry is None:
                raise ConnectionError("对方发了清单外的文件，已断开")
            target = dest_root / entry["rel"]
            target.parent.mkdir(parents=True, exist_ok=True)
            part = target.with_name(target.name + ".part")
            remaining, h = entry["size"], hashlib.sha256()
            with open(part, "wb") as out:
                while remaining > 0:
                    chunk = channel.recv_bytes(min(CHUNK, remaining))
                    if not chunk:
                        raise ConnectionError("同步中断，重发可增量续传")
                    out.write(chunk)
                    h.update(chunk)
                    remaining -= len(chunk)
                    done_bytes += len(chunk)
                    if self.on_progress:
                        self.on_progress(done_bytes, need_bytes, folder)
            if entry["sha256"] and h.hexdigest() != entry["sha256"]:
                part.unlink(missing_ok=True)
                channel.send_json({"ok": False,
                                   "message": f"校验不一致：{entry['path']}"})
                return
            os.replace(part, target)
            received += 1
        if self.history:
            self.history.add({"kind": "文件夹同步", "direction": "收到",
                              "peer": sender, "detail": folder,
                              "size": need_bytes, "path": str(dest_root),
                              "encrypted": bool(peer.get("encrypted"))})
        if self.on_file:
            try:
                self.on_file(dest_root, info)
            except Exception:  # noqa: BLE001
                pass
        channel.send_json({
            "ok": True, "path": str(dest_root), "received": received,
            "skipped": skipped,
            "message": f"同步完成：收到 {received} 个，跳过未变化 "
                       f"{skipped} 个，保存到 {dest_root}"})


def _connect(host: str, port: int, sender_name: str, encrypt: bool,
             identity: Identity | None, expected_fingerprint: str = "",
             timeout: float = 30):
    """连接对方。返回 (sock, 通道, 对方信息, 是否加密)。

    对方是 v1.0 旧版（不认识 hello）时自动明文兼容，调用方必须标注。
    指纹与预期不符直接断开（防中间人），不降级明文。
    """
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(120)
    if not encrypt:
        return sock, PlainChannel(sock), {"name": host, "fingerprint": ""}, False
    identity = identity or Identity()
    from .secure import x25519
    eph_priv = secrets.token_bytes(32)
    eph_pub = x25519(eph_priv)
    _send_json(sock, {"type": "hello", "enc": 1, "eph": eph_pub.hex(),
                      "id_pub": identity.public.hex(),
                      "from": sender_name, "version": VERSION})
    reply = json.loads(_recv_line_sock(sock).decode("utf-8"))
    if not reply.get("enc"):
        # 旧版不认识 hello：换一条连接明文兼容
        sock.close()
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(120)
        return sock, PlainChannel(sock), {"name": host, "fingerprint": ""}, False
    peer_eph = bytes.fromhex(str(reply.get("eph") or ""))
    peer_id = bytes.fromhex(str(reply.get("id_pub") or ""))
    if len(peer_eph) != 32 or len(peer_id) != 32:
        sock.close()
        raise ConnectionError("对方握手信息不对")
    peer_fp = fingerprint_of(peer_id)
    if expected_fingerprint and peer_fp != expected_fingerprint:
        sock.close()
        raise ConnectionError(
            f"对方指纹与收藏的不一致（{pretty_fingerprint(peer_fp)}），"
            "可能不是同一台设备，已断开")
    transcript = eph_pub + peer_eph + identity.public + peer_id
    expect = proof_tag(shared_secret(eph_priv, peer_id), b"receiver",
                       transcript)
    if not secrets.compare_digest(str(reply.get("proof") or ""), expect):
        sock.close()
        raise ConnectionError("对方身份验证失败，已断开")
    shared = shared_secret(eph_priv, peer_eph)
    channel = SecureChannel(sock, *session_keys(shared, transcript,
                                                initiator=True))
    channel.send_json({"type": "auth", "proof": proof_tag(
        shared_secret(identity.private, peer_eph), b"sender", transcript)})
    peer = {"name": str(reply.get("name") or host), "fingerprint": peer_fp,
            "avatar": avatar_of(peer_fp)}
    return sock, channel, peer, True


def _send_file_once(host, port, path, size, sha, sender_name, progress,
                    cancel, history, timeout, encrypt, identity,
                    expected_fingerprint, pause_event=None,
                    rate_limit_bps: float = 0) -> TransferResult:
    meter = SpeedMeter()
    try:
        sock, channel, peer, encrypted = _connect(
            host, port, sender_name, encrypt, identity,
            expected_fingerprint, timeout)
    except (OSError, ValueError, ConnectionError) as exc:
        return TransferResult(False, f"连接失败：{exc}", size=size,
                              sha256=sha)
    with sock:
        channel.send_json({"type": "file", "name": path.name, "size": size,
                           "sha256": sha, "from": sender_name,
                           "image": image_info_of_file(path)})
        reply = channel.recv_json()
        if not reply.get("ok"):
            return TransferResult(False, reply.get("message") or "对方拒绝",
                                  size=size, sha256=sha, encrypted=encrypted)
        offset = int(reply.get("offset") or 0)
        sent = offset
        limiter = RateLimiter(rate_limit_bps)
        with open(path, "rb") as src:
            src.seek(offset)
            while True:
                if cancel is not None and cancel.is_set():
                    return TransferResult(
                        False,
                        f"已取消（已发 {human_size(sent)} / "
                        f"{human_size(size)}，重发可断点续传）",
                        size=size, sha256=sha, encrypted=encrypted)
                while pause_event is not None and pause_event.is_set():
                    if cancel is not None and cancel.is_set():
                        break
                    time.sleep(0.2)
                chunk = src.read(CHUNK)
                if not chunk:
                    break
                if not limiter.wait(len(chunk), cancel):
                    return TransferResult(False, "已取消", size=size,
                                          sha256=sha, encrypted=encrypted)
                channel.send_bytes(chunk)
                sent += len(chunk)
                if progress:
                    progress(sent, size, meter.update(sent))
        final = channel.recv_json()
        note = "" if encrypted else "（对方旧版，明文传输）"
        if history:
            history.add({"kind": "文件",
                         "direction": "发出" if final.get("ok") else "发送失败",
                         "peer": peer.get("name") or host,
                         "detail": path.name, "size": size,
                         "path": str(path), "host": host, "port": port,
                         "fingerprint": peer.get("fingerprint", ""),
                         "encrypted": encrypted})
        return TransferResult(bool(final.get("ok")),
                              (final.get("message") or "") + note,
                              path=final.get("path") or "",
                              size=size, sha256=sha, encrypted=encrypted)


def send_file(host: str, port: int, path: Path,
              sender_name: str = "小狗传文件",
              progress=None, cancel: threading.Event | None = None,
              history: History | None = None,
              timeout: float = 30, encrypt: bool = True,
              identity: Identity | None = None,
              expected_fingerprint: str = "",
              retries: int = 2, pause_event=None,
              rate_limit_bps: float = 0) -> TransferResult:
    """发送文件：默认加密；断线自动重试并断点续传（拒绝/取消不重试）。"""
    path = Path(path)
    if not path.is_file():
        return TransferResult(False, f"文件不存在：{path}")
    size = path.stat().st_size
    sha = sha256_file(path)
    attempts = 0
    while True:
        attempts += 1
        try:
            result = _send_file_once(
                host, port, path, size, sha, sender_name, progress, cancel,
                history, timeout, encrypt, identity, expected_fingerprint,
                pause_event, rate_limit_bps)
        except (OSError, ValueError, ConnectionError) as exc:
            result = TransferResult(False, f"发送中断：{exc}", size=size,
                                   sha256=sha)
        result.attempts = attempts
        if result.ok or attempts > retries:
            if not result.ok and attempts > 1 and "中断" in result.message:
                result.message += f"（已重试 {attempts - 1} 次，"
                result.message += "重新发送可断点续传）"
            return result
        if cancel is not None and cancel.is_set():
            return result
        if any(word in result.message for word in
               ("拒绝", "取消", "指纹", "身份验证", "校验不一致")):
            return result
        time.sleep(min(0.5 * attempts, 2))


def send_folder_sync(host: str, port: int, path: Path,
                     sender_name: str = "小狗传文件", progress=None,
                     cancel: threading.Event | None = None,
                     history: History | None = None, timeout: float = 30,
                     encrypt: bool = True, identity: Identity | None = None,
                     expected_fingerprint: str = "", retries: int = 1,
                     pause_event=None, rate_limit_bps: float = 0,
                     ignore: tuple = ()) -> TransferResult:
    """文件夹增量同步：发清单，对方只回需要的，只传变化文件。

    中断后重跑会自动跳过已传好的（增量续传）；不删除对方多余文件。
    """
    path = Path(path)
    if not path.is_dir():
        return TransferResult(False, f"文件夹不存在：{path}")
    entries = build_manifest(path, ignore)
    total = sum(e["size"] for e in entries)
    attempts = 0
    while True:
        attempts += 1
        try:
            result = _send_folder_sync_once(
                host, port, path, entries, total, sender_name, progress,
                cancel, history, timeout, encrypt, identity,
                expected_fingerprint, pause_event, rate_limit_bps)
        except (OSError, ValueError, ConnectionError) as exc:
            result = TransferResult(False, f"同步中断：{exc}", size=total)
        result.attempts = attempts
        if result.ok or attempts > retries:
            return result
        if cancel is not None and cancel.is_set():
            return result
        if any(w in result.message for w in
               ("拒绝", "取消", "指纹", "身份验证", "校验不一致")):
            return result
        time.sleep(0.5)


def _send_folder_sync_once(host, port, path, entries, total, sender_name,
                           progress, cancel, history, timeout, encrypt,
                           identity, expected_fingerprint, pause_event,
                           rate_limit_bps) -> TransferResult:
    meter = SpeedMeter()
    try:
        sock, channel, peer, encrypted = _connect(
            host, port, sender_name, encrypt, identity,
            expected_fingerprint, timeout)
    except (OSError, ValueError, ConnectionError) as exc:
        return TransferResult(False, f"连接失败：{exc}", size=total)
    with sock:
        channel.send_json({"type": "folder_sync", "name": path.name,
                           "entries": entries, "from": sender_name})
        reply = channel.recv_json()
        if not reply.get("ok"):
            return TransferResult(False, reply.get("message") or "对方拒绝",
                                  size=total, encrypted=encrypted)
        needed = set(reply.get("needed") or [])
        todo = [e for e in entries if e["path"] in needed]
        need_bytes = sum(e["size"] for e in todo)
        limiter = RateLimiter(rate_limit_bps)
        sent = 0
        for entry in todo:
            if cancel is not None and cancel.is_set():
                return TransferResult(
                    False, "已取消（重发可增量续传，只传剩下的）",
                    size=total, encrypted=encrypted)
            channel.send_json({"type": "sync_file", "path": entry["path"],
                               "size": entry["size"],
                               "sha256": entry["sha256"]})
            with open(path / entry["path"], "rb") as src:
                while True:
                    while pause_event is not None and pause_event.is_set():
                        if cancel is not None and cancel.is_set():
                            break
                        time.sleep(0.2)
                    chunk = src.read(CHUNK)
                    if not chunk:
                        break
                    if not limiter.wait(len(chunk), cancel):
                        return TransferResult(False, "已取消", size=total,
                                              encrypted=encrypted)
                    channel.send_bytes(chunk)
                    sent += len(chunk)
                    if progress:
                        progress(sent, need_bytes, meter.update(sent))
        channel.send_json({"type": "sync_done"})
        final = channel.recv_json()
        note = "" if encrypted else "（对方旧版，明文传输）"
        if history:
            history.add({"kind": "文件夹同步",
                         "direction": "发出" if final.get("ok") else "发送失败",
                         "peer": peer.get("name") or host,
                         "detail": path.name, "size": need_bytes,
                         "path": str(path), "host": host, "port": port,
                         "fingerprint": peer.get("fingerprint", ""),
                         "encrypted": encrypted})
        return TransferResult(bool(final.get("ok")),
                              (final.get("message") or "") + note,
                              path=final.get("path") or "", size=need_bytes,
                              encrypted=encrypted)


def send_text(host: str, port: int, text: str,
              sender_name: str = "小狗传文件",
              history: History | None = None, encrypt: bool = True,
              identity: Identity | None = None,
              expected_fingerprint: str = "") -> TransferResult:
    try:
        sock, channel, peer, encrypted = _connect(
            host, port, sender_name, encrypt, identity,
            expected_fingerprint, timeout=15)
        with sock:
            channel.send_json({"type": "text", "text": text,
                               "from": sender_name})
            reply = channel.recv_json()
        if history and reply.get("ok"):
            history.add({"kind": "文字", "direction": "发出",
                         "peer": peer.get("name") or host,
                         "detail": text[:80], "host": host, "port": port,
                         "encrypted": encrypted})
        note = "" if encrypted else "（对方旧版，明文传输）"
        return TransferResult(bool(reply.get("ok")),
                              (reply.get("message") or "") + note,
                              encrypted=encrypted)
    except (OSError, ValueError, ConnectionError) as exc:
        return TransferResult(False, f"发送失败：{exc}")


# ---------------------------------------------------------------- 手机网页

WEB_PAGE = """<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>小狗传文件</title><style>
:root{color-scheme:light dark}
body{font-family:system-ui,sans-serif;margin:0;padding:20px;background:#f6f7f9;color:#222}
.card{background:#fff;border-radius:14px;padding:18px;margin:14px auto;max-width:560px;
box-shadow:0 2px 10px rgba(0,0,0,.08)}h1{font-size:22px;text-align:center}
button{background:#2f7cf6;color:#fff;border:0;border-radius:10px;padding:12px 20px;
font-size:16px;width:100%}input,textarea{width:100%;box-sizing:border-box;padding:10px;
border:1px solid #ccc;border-radius:10px;margin:8px 0;font-size:16px;background:transparent;color:inherit}
a{display:block;padding:10px 0;color:#2f7cf6;text-decoration:none}
#msg{white-space:pre-wrap}
#drop{border:2px dashed #2f7cf6;border-radius:12px;padding:26px 10px;text-align:center;
color:#2f7cf6;margin:8px 0;cursor:pointer}
#drop.over{background:rgba(47,124,246,.12)}
progress{width:100%;height:18px;display:none}
@media(prefers-color-scheme:dark){body{background:#1e1f24;color:#eee}
.card{background:#2a2b31;box-shadow:none}}
</style></head><body>
<h1>🐶 小狗传文件</h1>
<div class="card"><b>上传文件到电脑</b>
<input id="pin" placeholder="PIN（电脑上显示的 4 位数）" inputmode="numeric">
<div id="drop">把文件拖到这里，或点这里选文件<br>
<small>也可以直接粘贴截图/图片（Ctrl+V）</small></div>
<input id="file" type="file" multiple hidden>
<progress id="bar" value="0" max="100"></progress>
<p id="msg"></p></div>
<div class="card"><b>电脑分享的文件（点下载）</b><div id="shared">加载中…</div>
<button onclick="loadShared()" style="margin-top:8px">刷新列表</button></div>
<div class="card"><b>电脑分享的文字（点复制）</b><div id="texts">暂无</div>
<button onclick="loadTexts()" style="margin-top:8px">刷新文字</button></div>
<div class="card"><b>发送文字到电脑</b>
<textarea id="text" rows="3" placeholder="输入文字"></textarea>
<button onclick="sendText()">发送文字</button></div>
<script>
const $=id=>document.getElementById(id);
const pin=()=>$('pin').value.trim();
const urlPin=new URLSearchParams(location.search).get('pin');
if(urlPin)$('pin').value=urlPin;
const drop=$('drop');
drop.onclick=()=>$('file').click();
$('file').onchange=e=>upload([...e.target.files]);
['dragenter','dragover'].forEach(ev=>drop.addEventListener(ev,e=>{
e.preventDefault();drop.classList.add('over')}));
['dragleave','drop'].forEach(ev=>drop.addEventListener(ev,e=>{
e.preventDefault();drop.classList.remove('over')}));
drop.addEventListener('drop',e=>upload([...e.dataTransfer.files]));
document.addEventListener('paste',e=>{
const files=[...(e.clipboardData||{}).files||[]];
if(files.length){e.preventDefault();upload(files)}});
function uploadOne(f,done,total){return new Promise(resolve=>{
const xhr=new XMLHttpRequest();
xhr.open('POST','/upload?name='+encodeURIComponent(f.name));
xhr.setRequestHeader('X-Pin',pin());
xhr.upload.onprogress=e=>{if(e.lengthComputable){
const pct=Math.round((done+e.loaded)/total*100);
$('bar').value=pct;$('msg').textContent=
'上传中 '+pct+'%（'+f.name+'）'}};
xhr.onload=()=>resolve(xhr.responseText);
xhr.onerror=()=>resolve('❌ 上传失败，检查 Wi-Fi 后重试');
xhr.send(f)})}
async function upload(files){if(!files.length)return;
const total=files.reduce((a,f)=>a+f.size,0)||1;let done=0;
$('bar').style.display='block';
for(const f of files){$('msg').textContent=await uploadOne(f,done,total);
done+=f.size}
$('bar').value=100;setTimeout(()=>$('bar').style.display='none',1500)}
async function sendText(){const t=$('text').value;
const r=await fetch('/text',{method:'POST',headers:{'X-Pin':pin()},body:t});
$('msg').textContent=await r.text()}
async function loadShared(){const r=await fetch('/shared');
const list=await r.json();const box=$('shared');
box.innerHTML=list.length?(list.length>1?
'<a href="/download-all?pin='+encodeURIComponent(pin())+
'">⬇ 📦 全部打包下载（'+list.length+' 个）</a>':'')+list.map(f=>
'<a href="/download/'+f.id+'?pin='+encodeURIComponent(pin())+'">⬇ '+
f.icon+' '+f.name+'（'+f.size_h+'）</a>').join(''):'暂无分享文件'}
async function loadTexts(){const r=await fetch('/texts?pin='+
encodeURIComponent(pin()));if(!r.ok){$('texts').textContent='输入 PIN 后刷新';return}
const list=await r.json();const box=$('texts');box.innerHTML='';
if(!list.length){box.textContent='暂无';return}
list.forEach(t=>{const d=document.createElement('div');
const span=document.createElement('span');span.textContent=t;
const b=document.createElement('button');b.textContent='📋 复制';
b.style.width='auto';b.style.marginLeft='8px';
b.onclick=()=>navigator.clipboard&&navigator.clipboard.writeText(t);
d.append(span,b);box.append(d)})}
loadShared();loadTexts();
</script></body></html>"""


class WebShare:
    """手机浏览器互传：上传到保存目录、下载分享文件、发文字。带 PIN。"""

    def __init__(self, save_dir: Path, port: int = WEB_PORT,
                 pin: str | None = None, on_text=None, on_upload=None,
                 history: History | None = None):
        self.save_dir = Path(save_dir)
        self.port = port
        self.pin = pin if pin is not None else f"{secrets.randbelow(10000):04d}"
        self.on_text = on_text
        self.on_upload = on_upload
        self.history = history
        self.shared: dict[str, Path] = {}
        self._shared_expiry: dict[str, float] = {}
        self.shared_texts: list[str] = []
        self.texts: list[dict] = []
        self.limiter = ConnectionLimiter()
        self._server: ThreadingHTTPServer | None = None

    def share_file(self, path: Path, ttl_seconds: float = 0) -> str:
        """分享文件给手机；ttl_seconds>0 时到期自动取消（学 Send Anywhere）。"""
        fid = uuid.uuid4().hex[:10]
        self.shared[fid] = Path(path)
        if ttl_seconds and ttl_seconds > 0:
            self._shared_expiry[fid] = time.time() + ttl_seconds
        return fid

    def share_text(self, text: str) -> None:
        """把文字分享到手机网页（手机点复制，学 LocalSend 文字互传）。"""
        text = (text or "").strip()[:100000]
        if text:
            self.shared_texts.insert(0, text)
            self.shared_texts = self.shared_texts[:20]

    def _prune_expired(self) -> None:
        now = time.time()
        for fid in [f for f, exp in self._shared_expiry.items()
                    if exp <= now]:
            self.shared.pop(fid, None)
            self._shared_expiry.pop(fid, None)

    def unshare_file(self, fid: str) -> bool:
        self._shared_expiry.pop(fid, None)
        return self.shared.pop(fid, None) is not None

    def clear_shared(self) -> None:
        self.shared.clear()
        self._shared_expiry.clear()

    def url(self) -> str:
        return f"http://{local_ip()}:{self.port}/"

    def url_with_pin(self) -> str:
        """扫码直达链接（带 PIN，扫码即打开不用手打）。"""
        return self.url() + (f"?pin={self.pin}" if self.pin else "")

    def start(self) -> int:
        self.save_dir.mkdir(parents=True, exist_ok=True)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # 静默
                pass

            def _pin_ok(self, query: dict) -> bool:
                if not outer.pin:
                    return True
                given = self.headers.get("X-Pin") or (
                    query.get("pin") or [""])[0]
                return secrets.compare_digest(str(given), outer.pin)

            def _reply(self, code: int, body, ctype="text/plain; charset=utf-8"):
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                query = urllib.parse.parse_qs(parsed.query)
                if parsed.path == "/":
                    self._reply(200, WEB_PAGE, "text/html; charset=utf-8")
                elif parsed.path == "/texts":
                    if not self._pin_ok(query):
                        self._reply(403, "PIN 不对")
                        return
                    self._reply(200, json.dumps(outer.shared_texts,
                                                ensure_ascii=False),
                                "application/json; charset=utf-8")
                elif parsed.path == "/shared":
                    outer._prune_expired()
                    items = [{"id": fid, "name": p.name,
                              "icon": file_icon(p.name),
                              "size": p.stat().st_size,
                              "size_h": human_size(p.stat().st_size)}
                             for fid, p in outer.shared.items() if p.exists()]
                    self._reply(200, json.dumps(items, ensure_ascii=False),
                                "application/json; charset=utf-8")
                elif parsed.path == "/download-all":
                    if not self._pin_ok(query):
                        self._reply(403, "PIN 不对")
                        return
                    outer._prune_expired()
                    files = [p for p in outer.shared.values() if p.is_file()]
                    if not files:
                        self._reply(404, "暂无分享文件")
                        return
                    import zipfile
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header(
                        "Content-Disposition",
                        "attachment; filename*=UTF-8''" +
                        urllib.parse.quote("小狗传文件-分享.zip"))
                    self.end_headers()
                    with zipfile.ZipFile(self.wfile, "w",
                                         zipfile.ZIP_DEFLATED) as zf:
                        seen = set()
                        for path in files:
                            arc = path.name
                            if arc in seen:
                                arc = f"{path.stem}-{len(seen)}{path.suffix}"
                            seen.add(arc)
                            zf.write(path, arc)
                    if outer.history:
                        outer.history.add(
                            {"kind": "文件", "direction": "网页打包下载",
                             "peer": self.client_address[0],
                             "detail": f"{len(files)} 个文件"})
                elif parsed.path.startswith("/download/"):
                    if not self._pin_ok(query):
                        self._reply(403, "PIN 不对")
                        return
                    outer._prune_expired()
                    fid = parsed.path.rsplit("/", 1)[-1]
                    path = outer.shared.get(fid)
                    if not path or not path.is_file():
                        self._reply(404, "文件不存在")
                        return
                    size = path.stat().st_size
                    # HTTP Range 断点下载：手机下载中断可续传（学浏览器下载器）
                    start, end, status = 0, size - 1, 200
                    range_hdr = self.headers.get("Range") or ""
                    m = re.match(r"bytes=(\d*)-(\d*)$", range_hdr.strip())
                    if m and (m.group(1) or m.group(2)):
                        if m.group(1):
                            start = int(m.group(1))
                            end = int(m.group(2)) if m.group(2) else size - 1
                        else:  # suffix: 最后 N 字节
                            start = max(size - int(m.group(2)), 0)
                        end = min(end, size - 1)
                        if start > end or start >= size:
                            self.send_response(416)
                            self.send_header("Content-Range",
                                             f"bytes */{size}")
                            self.end_headers()
                            return
                        status = 206
                    length = max(end - start + 1, 0) if size else 0
                    self.send_response(status)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    if status == 206:
                        self.send_header(
                            "Content-Range",
                            f"bytes {start}-{end}/{size}")
                    self.send_header(
                        "Content-Disposition",
                        "attachment; filename*=UTF-8''" +
                        urllib.parse.quote(path.name))
                    self.send_header("Content-Length", str(length))
                    self.end_headers()
                    with open(path, "rb") as src:
                        src.seek(start)
                        remaining = length
                        while remaining > 0:
                            chunk = src.read(min(CHUNK, remaining))
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            remaining -= len(chunk)
                    if outer.history:
                        outer.history.add({"kind": "文件", "direction": "网页下载",
                                           "peer": self.client_address[0],
                                           "detail": path.name, "size": size})
                else:
                    self._reply(404, "没有这个页面")

            def do_POST(self):
                parsed = urllib.parse.urlparse(self.path)
                query = urllib.parse.parse_qs(parsed.query)
                if not self._pin_ok(query):
                    self._reply(403, "PIN 不对，看看电脑上显示的 4 位数")
                    return
                length = int(self.headers.get("Content-Length") or 0)
                if parsed.path == "/upload":
                    raw_name = (query.get("name") or ["未命名文件"])[0]
                    name = sanitize_filename(raw_name)
                    final = unique_path(outer.save_dir, name)
                    part = final.with_name(final.name + ".uploading")
                    remaining = length
                    h = hashlib.sha256()
                    with open(part, "wb") as out:
                        while remaining > 0:
                            chunk = self.rfile.read(min(CHUNK, remaining))
                            if not chunk:
                                break
                            out.write(chunk)
                            h.update(chunk)
                            remaining -= len(chunk)
                    if remaining > 0:
                        part.unlink(missing_ok=True)
                        self._reply(400, "上传中断，请重试")
                        return
                    os.replace(part, final)
                    if outer.on_upload:
                        outer.on_upload(final)
                    if outer.history:
                        outer.history.add({"kind": "文件", "direction": "网页收到",
                                           "peer": self.client_address[0],
                                           "detail": final.name,
                                           "size": length})
                    self._reply(200, f"✅ 已上传 {final.name}"
                                     f"（{human_size(length)}）到电脑")
                elif parsed.path == "/text":
                    body = self.rfile.read(min(length, 100000))
                    text = body.decode("utf-8", "replace")
                    outer.texts.append({"text": text,
                                        "from": self.client_address[0]})
                    if outer.on_text:
                        outer.on_text(text, self.client_address[0])
                    if outer.history:
                        outer.history.add({"kind": "文字", "direction": "网页收到",
                                           "peer": self.client_address[0],
                                           "detail": text[:80]})
                    self._reply(200, "✅ 文字已发送到电脑")
                else:
                    self._reply(404, "没有这个页面")

        self._server = ThreadingHTTPServer(("", self.port), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self.port

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()


def send_path(host: str, port: int, path: Path, folder_mode: str = "zip",
              **kwargs) -> TransferResult:
    """发送文件或文件夹。

    folder_mode="sync"：增量同步（保留结构、只传变化，学 Syncthing）；
    "zip"：打包成 zip 再发（旧行为）。限速等参数经 kwargs 透传。
    """
    path = Path(path)
    if path.is_file():
        return send_file(host, port, path, **kwargs)
    if path.is_dir() and folder_mode == "sync":
        return send_folder_sync(host, port, path, **kwargs)
    if path.is_dir():
        import tempfile
        import zipfile
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / (path.name + ".zip")
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
                for item in sorted(path.rglob("*")):
                    if item.is_file():
                        zf.write(item, item.relative_to(path.parent))
            return send_file(host, port, archive, **kwargs)
    return TransferResult(False, f"路径不存在：{path}")


def discover_subnet(port: int = TRANSFER_PORT, base_ip: str | None = None,
                    timeout: float = 0.4) -> list[Device]:
    """子网扫描兜底：UDP 广播被路由器拦时，逐个 TCP 探 /24 网段。"""
    import concurrent.futures
    base = base_ip or local_ip()
    prefix = ".".join(base.split(".")[:3])
    found: list[Device] = []

    def probe(last: int):
        ip = f"{prefix}.{last}"
        try:
            with socket.create_connection((ip, port), timeout=timeout) as s:
                s.settimeout(timeout)
                f = s.makefile("rb")
                _send_json(s, {"type": "ping"})
                reply = _recv_json(f)
                if reply.get("app") == APP:
                    fp = str(reply.get("fingerprint") or "")
                    return Device(name=str(reply.get("name") or ip), ip=ip,
                                  port=port, fingerprint=fp,
                                  avatar=str(reply.get("avatar")
                                             or avatar_of(fp)),
                                  version=str(reply.get("version") or ""))
        except (OSError, ValueError):
            return None
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        for dev in pool.map(probe, range(1, 255)):
            if dev:
                found.append(dev)
    return sorted(found, key=lambda d: d.name)


# ---------------------------------------------------------------- 传输队列

@dataclass
class QueueItem:
    path: Path
    host: str
    port: int
    fingerprint: str = ""
    status: str = "等待"          # 等待/发送中/完成/失败/已取消
    done: int = 0
    total: int = 0
    message: str = ""

    @property
    def name(self) -> str:
        return Path(self.path).name


class TransferQueue:
    """批量发送队列：逐个发，单个失败不卡住后面，可暂停/取消/重试失败。

    学 Warpinator/NitroShare 的队列与 Link Mesh 的「队列 x/y、失败不阻塞」。
    """

    def __init__(self, sender_name: str = "小狗传文件", history=None,
                 identity: Identity | None = None, on_update=None,
                 rate_limit_bps: float = 0, folder_mode: str = "zip",
                 delay_seconds: float = 0):
        self.rate_limit_bps = rate_limit_bps
        self.folder_mode = folder_mode
        self.delay_seconds = delay_seconds  # 定时发送：延迟秒数后才开始
        self.sender_name = sender_name
        self.history = history
        self.identity = identity
        self.on_update = on_update    # (queue) -> None，任意线程调用
        self.items: list[QueueItem] = []
        self.pause_event = threading.Event()   # set=暂停
        self._cancel_current = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.current: QueueItem | None = None

    def add(self, paths, host: str, port: int,
            fingerprint: str = "") -> list[QueueItem]:
        added = []
        with self._lock:
            for path in paths:
                path = Path(path)
                if path.is_file():
                    total = path.stat().st_size
                elif path.is_dir() and self.folder_mode == "sync":
                    total = sum(e["size"] for e in build_manifest(path))
                elif path.is_dir():
                    total = sum(f.stat().st_size for f in path.rglob("*")
                                if f.is_file())
                else:
                    total = 0
                item = QueueItem(path=path, host=host, port=port,
                                 fingerprint=fingerprint, total=total)
                self.items.append(item)
                added.append(item)
        self._notify()
        return added

    def remove_waiting(self, index: int) -> bool:
        with self._lock:
            if 0 <= index < len(self.items) \
                    and self.items[index].status == "等待":
                del self.items[index]
                self._notify()
                return True
        return False

    def clear_finished(self) -> None:
        with self._lock:
            self.items = [i for i in self.items
                          if i.status in ("等待", "发送中")]
        self._notify()

    @property
    def overall(self) -> tuple[int, int, int, int]:
        """(已完成数, 总数, 已发字节, 总字节)。"""
        done_n = sum(1 for i in self.items if i.status == "完成")
        done_b = sum(i.total if i.status == "完成" else i.done
                     for i in self.items)
        return done_n, len(self.items), done_b, sum(i.total
                                                    for i in self.items)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._work, daemon=True)
        self._thread.start()

    def pause(self) -> None:
        self.pause_event.set()
        self._notify()

    def resume(self) -> None:
        self.pause_event.clear()
        self._notify()

    def cancel_current(self) -> None:
        self._cancel_current.set()

    def retry_failed(self) -> int:
        count = 0
        with self._lock:
            for item in self.items:
                if item.status in ("失败", "已取消"):
                    item.status, item.done, item.message = "等待", 0, ""
                    count += 1
        if count:
            self.start()
        self._notify()
        return count

    def _notify(self) -> None:
        if self.on_update:
            try:
                self.on_update(self)
            except Exception:  # noqa: BLE001
                pass

    def _work(self) -> None:
        if self.delay_seconds > 0:
            # 定时发送（调度）：等待期间可暂停逻辑外取消整队
            waited = 0.0
            while waited < self.delay_seconds and not self._stop.is_set():
                time.sleep(min(0.5, self.delay_seconds - waited))
                waited += 0.5
            self.delay_seconds = 0
        while not self._stop.is_set():
            with self._lock:
                item = next((i for i in self.items
                             if i.status == "等待"), None)
            if item is None:
                break
            self.current = item
            item.status = "发送中"
            self._cancel_current = threading.Event()
            self._notify()

            def progress(done, total, speed, _item=item):
                _item.done, _item.total = done, total
                self._notify()

            result = send_path(
                item.host, item.port, item.path,
                folder_mode=self.folder_mode,
                sender_name=self.sender_name, progress=progress,
                cancel=self._cancel_current, history=self.history,
                identity=self.identity,
                expected_fingerprint=item.fingerprint,
                pause_event=self.pause_event,
                rate_limit_bps=self.rate_limit_bps)
            item.message = result.message
            if result.ok:
                item.status, item.done = "完成", item.total
            elif "取消" in result.message:
                item.status = "已取消"
            else:
                item.status = "失败"
            self.current = None
            self._notify()
        self._notify()
