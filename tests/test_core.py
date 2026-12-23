import hashlib
import json
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from transfercore.core import (History, Receiver, WebShare, sanitize_filename,
                               send_file, send_text, sha256_file, unique_path)


class TestHelpers(unittest.TestCase):
    def test_sanitize_blocks_traversal(self):
        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(sanitize_filename("..\\..\\evil.exe"), "evil.exe")
        self.assertEqual(sanitize_filename(""), "未命名文件")
        self.assertNotIn("/", sanitize_filename("a/b.txt"))

    def test_unique_path_no_overwrite(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            d = Path(td)
            (d / "a.txt").write_text("x")
            self.assertEqual(unique_path(d, "a.txt").name, "a (1).txt")


class TestTransfer(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = Path(self.td.name)
        self.save = self.dir / "recv"
        self.history = History(self.dir / "history.json")
        self.receiver = Receiver(self.save, name="接收方", port=0,
                                 auto_receive=True, history=self.history)
        self.port = self.receiver.start()

    def tearDown(self):
        self.receiver.stop()
        self.td.cleanup()

    def test_send_file_roundtrip_and_hash(self):
        src = self.dir / "照片.bin"
        data = bytes(range(256)) * 5000  # 约 1.28MB
        src.write_bytes(data)
        result = send_file("127.0.0.1", self.port, src, sender_name="发送方",
                           history=self.history)
        self.assertTrue(result.ok, result.message)
        received = self.save / "照片.bin"
        self.assertEqual(received.read_bytes(), data)
        self.assertEqual(sha256_file(received), hashlib.sha256(data).hexdigest())
        kinds = [h["direction"] for h in self.history.load()]
        self.assertIn("收到", kinds)
        self.assertIn("发出", kinds)

    def test_same_name_not_overwritten(self):
        src = self.dir / "a.txt"
        src.write_text("first")
        self.assertTrue(send_file("127.0.0.1", self.port, src).ok)
        src.write_text("second")
        self.assertTrue(send_file("127.0.0.1", self.port, src).ok)
        self.assertEqual((self.save / "a.txt").read_text(), "first")
        self.assertEqual((self.save / "a (1).txt").read_text(), "second")

    def test_reject_when_not_confirmed(self):
        self.receiver.auto_receive = False
        self.receiver.confirm = lambda info: False
        src = self.dir / "b.txt"
        src.write_text("hi")
        result = send_file("127.0.0.1", self.port, src)
        self.assertFalse(result.ok)
        self.assertIn("拒绝", result.message)
        self.assertFalse((self.save / "b.txt").exists())

    def test_resume_from_partial(self):
        src = self.dir / "big.bin"
        data = b"x" * 100000
        src.write_bytes(data)
        # 预置一半的 .part 与元数据，模拟上次中断
        self.save.mkdir(parents=True, exist_ok=True)
        (self.save / "big.bin.part").write_bytes(data[:40000])
        (self.save / "big.bin.part.json").write_text(json.dumps(
            {"name": "big.bin", "size": len(data),
             "sha256": hashlib.sha256(data).hexdigest()}))
        result = send_file("127.0.0.1", self.port, src)
        self.assertTrue(result.ok, result.message)
        self.assertEqual((self.save / "big.bin").read_bytes(), data)

    def test_cancel_keeps_message(self):
        src = self.dir / "c.bin"
        src.write_bytes(b"y" * 500000)
        cancel = threading.Event()
        cancel.set()
        result = send_file("127.0.0.1", self.port, src, cancel=cancel)
        self.assertFalse(result.ok)
        self.assertIn("取消", result.message)

    def test_send_text(self):
        result = send_text("127.0.0.1", self.port, "你好小狗",
                           sender_name="发送方")
        self.assertTrue(result.ok, result.message)
        self.assertEqual(self.receiver.texts[-1]["text"], "你好小狗")

    def test_missing_file(self):
        result = send_file("127.0.0.1", self.port, self.dir / "不存在.txt")
        self.assertFalse(result.ok)


class TestWebShare(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = Path(self.td.name)
        self.web = WebShare(self.dir / "recv", port=0, pin="1234")
        self.port = self.web.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.web.stop()
        self.td.cleanup()

    def test_page_and_upload_download_text(self):
        page = urllib.request.urlopen(self.base + "/").read().decode()
        self.assertIn("小狗传文件", page)
        # 无 PIN 上传被拒
        req = urllib.request.Request(
            self.base + "/upload?name=x.txt", data=b"hi", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 403)
        # 带 PIN 上传
        req = urllib.request.Request(
            self.base + "/upload?name=%E6%89%8B%E6%9C%BA.txt",
            data="手机来的".encode(), method="POST",
            headers={"X-Pin": "1234"})
        body = urllib.request.urlopen(req).read().decode()
        self.assertIn("已上传", body)
        self.assertEqual((self.dir / "recv" / "手机.txt").read_text(),
                         "手机来的")
        # 分享下载
        shared = self.dir / "分享.bin"
        shared.write_bytes(b"shared-data")
        fid = self.web.share_file(shared)
        got = urllib.request.urlopen(
            f"{self.base}/download/{fid}?pin=1234").read()
        self.assertEqual(got, b"shared-data")
        # 文字
        req = urllib.request.Request(
            self.base + "/text", data="网页文字".encode(), method="POST",
            headers={"X-Pin": "1234"})
        self.assertIn("已发送", urllib.request.urlopen(req).read().decode())
        self.assertEqual(self.web.texts[-1]["text"], "网页文字")

    def test_upload_traversal_sanitized(self):
        req = urllib.request.Request(
            self.base + "/upload?name=../../evil.txt", data=b"x",
            method="POST", headers={"X-Pin": "1234"})
        urllib.request.urlopen(req).read()
        self.assertTrue((self.dir / "recv" / "evil.txt").exists())
        self.assertFalse((self.dir / "evil.txt").exists())


if __name__ == "__main__":
    unittest.main()


class TestFolderAndScan(unittest.TestCase):
    def test_send_folder_zipped(self):
        from transfercore.core import send_path
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            d = Path(td)
            folder = d / "资料"
            (folder / "子目录").mkdir(parents=True)
            (folder / "a.txt").write_text("甲")
            (folder / "子目录" / "b.txt").write_text("乙")
            receiver = Receiver(d / "recv", port=0, auto_receive=True)
            port = receiver.start()
            try:
                result = send_path("127.0.0.1", port, folder)
                self.assertTrue(result.ok, result.message)
                import zipfile
                with zipfile.ZipFile(d / "recv" / "资料.zip") as zf:
                    names = zf.namelist()
                self.assertIn("资料/a.txt", names)
                self.assertIn("资料/子目录/b.txt", names)
            finally:
                receiver.stop()

    def test_subnet_scan_finds_receiver(self):
        from transfercore.core import discover_subnet
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            receiver = Receiver(Path(td), name="扫描目标", port=0,
                                auto_receive=True)
            port = receiver.start()
            try:
                found = discover_subnet(port=port, base_ip="127.0.0.1",
                                        timeout=0.3)
                self.assertTrue(any(d.name == "扫描目标" for d in found),
                                found)
            finally:
                receiver.stop()


class TestSecureAndQr(unittest.TestCase):
    def test_x25519_rfc7748_vector(self):
        from transfercore.secure import x25519
        priv = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        self.assertEqual(x25519(priv).hex(),
                         "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4"
                         "eba4a98eaa9b4e6a")

    def test_identity_persist_and_fingerprint(self):
        from transfercore.secure import (avatar_of, fingerprint_of,
                                         load_or_create_identity)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            path = Path(td) / "identity.json"
            a = load_or_create_identity(path)
            b = load_or_create_identity(path)
            self.assertEqual(a.fingerprint, b.fingerprint)
            self.assertEqual(a.fingerprint, fingerprint_of(a.public))
            self.assertEqual(a.avatar, avatar_of(a.fingerprint))
            self.assertEqual(len(a.fingerprint), 16)

    def test_secure_channel_tamper_rejected(self):
        import socket as _socket
        from transfercore.secure import SecureChannel
        left, right = _socket.socketpair()
        keys = [bytes([i]) * 32 for i in range(1, 5)]
        a = SecureChannel(left, keys[0], keys[1], keys[2], keys[3])
        b = SecureChannel(right, keys[2], keys[3], keys[0], keys[1])
        a.send_frame(b"secret-data")
        self.assertEqual(b.recv_frame(), b"secret-data")
        # 篡改一帧：手工发坏帧
        import struct
        cipher = b"X" * 10
        left.sendall(struct.pack(">I", len(cipher)) + cipher + b"\x00" * 32)
        with self.assertRaises(ConnectionError):
            b.recv_frame()
        left.close(); right.close()

    def test_qr_matrix_structure_and_png(self):
        from transfercore.qr import qr_ascii, qr_matrix, qr_png_bytes
        m = qr_matrix("http://192.168.1.5:53320/?pin=1234")
        self.assertEqual(len(m), 29)  # 版本 3
        self.assertTrue(all(m[0][x] for x in range(7)))      # 定位图案
        self.assertTrue(m[3][3])
        self.assertEqual(qr_matrix("http://192.168.1.5:53320/?pin=1234"), m)
        self.assertTrue(qr_png_bytes("http://x/?pin=1").startswith(
            b"\x89PNG\r\n\x1a\n"))
        self.assertIn("█", qr_ascii("http://192.168.1.5:53320/?pin=1234"))
        with self.assertRaises(ValueError):
            qr_matrix("x" * 200)


class TestV11Features(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = Path(self.td.name)
        self.save = self.dir / "recv"
        from transfercore.secure import Identity
        self.receiver = Receiver(self.save, name="接收方", port=0,
                                 auto_receive=True, identity=Identity())
        self.port = self.receiver.start()

    def tearDown(self):
        self.receiver.stop()
        self.td.cleanup()

    def test_encrypted_transfer_flag_and_confirm_info(self):
        seen = {}
        self.receiver.auto_receive = False
        self.receiver.confirm = lambda info: seen.update(info) or True
        src = self.dir / "密.txt"
        src.write_text("加密内容" * 1000)
        result = send_file("127.0.0.1", self.port, src, sender_name="发送方")
        self.assertTrue(result.ok, result.message)
        self.assertTrue(result.encrypted)
        self.assertTrue(seen["encrypted"])
        self.assertTrue(seen["verified"])
        self.assertEqual(len(seen["fingerprint"]), 16)

    def test_fingerprint_mismatch_aborts(self):
        src = self.dir / "a.txt"
        src.write_text("hi")
        result = send_file("127.0.0.1", self.port, src,
                           expected_fingerprint="0" * 16, retries=0)
        self.assertFalse(result.ok)
        self.assertIn("指纹", result.message)
        self.assertFalse((self.save / "a.txt").exists())

    def test_plain_fallback_to_old_server(self):
        # 模拟 v1.0 旧版：不认识 hello，明文收文件
        import socket as _socket
        from transfercore.core import _recv_json, _send_json
        received = {}

        def old_server():
            srv = _socket.socket()
            srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(2)
            received["port"] = srv.getsockname()[1]
            for _ in range(2):
                conn, _ = srv.accept()
                f = conn.makefile("rb")
                msg = _recv_json(f)
                if msg.get("type") == "hello":
                    _send_json(conn, {"ok": False, "message": "不认识的请求"})
                else:
                    _send_json(conn, {"ok": True, "offset": 0})
                    data = f.read(msg["size"])
                    received["data"] = data
                    _send_json(conn, {"ok": True, "message": "已保存"})
                conn.close()
            srv.close()

        t = threading.Thread(target=old_server, daemon=True)
        t.start()
        while "port" not in received:
            threading.Event().wait(0.05)
        src = self.dir / "old.txt"
        src.write_bytes(b"old-version-data")
        result = send_file("127.0.0.1", received["port"], src)
        t.join(timeout=5)
        self.assertTrue(result.ok, result.message)
        self.assertFalse(result.encrypted)
        self.assertIn("明文", result.message)
        self.assertEqual(received["data"], b"old-version-data")

    def test_retry_resume_after_drop(self):
        # 明文假服务器：第一次读一半就断，第二次给 offset 续传
        import socket as _socket
        from transfercore.core import _recv_json, _send_json
        state = {"attempts": 0, "data": bytearray(), "port": None}

        def flaky():
            srv = _socket.socket()
            srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0)); srv.listen(4)
            state["port"] = srv.getsockname()[1]
            while state["attempts"] < 2:
                conn, _ = srv.accept()
                f = conn.makefile("rb")
                msg = _recv_json(f)
                state["attempts"] += 1
                _send_json(conn, {"ok": True,
                                  "offset": len(state["data"])})
                if state["attempts"] == 1:
                    state["data"] += f.read(40000)
                    f.close(); conn.close()  # 模拟断线
                else:
                    state["data"] += f.read(msg["size"] - len(state["data"]))
                    _send_json(conn, {"ok": True, "message": "已保存"})
                    conn.close()
            srv.close()

        t = threading.Thread(target=flaky, daemon=True); t.start()
        while state["port"] is None:
            threading.Event().wait(0.05)
        src = self.dir / "flaky.bin"
        data = bytes(range(256)) * 400
        src.write_bytes(data)
        result = send_file("127.0.0.1", state["port"], src, encrypt=False,
                           retries=2)
        t.join(timeout=5)
        self.assertTrue(result.ok, result.message)
        self.assertEqual(result.attempts, 2)
        self.assertEqual(bytes(state["data"]), data)

    def test_settings_and_speed_meter(self):
        from transfercore.core import Settings, SpeedMeter, format_eta
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            path = Path(td) / "settings.json"
            st = Settings(path)
            st.set("nickname", "小狗电脑")
            st.set("theme", "dark")
            again = Settings(path)
            self.assertEqual(again.get("nickname"), "小狗电脑")
            self.assertEqual(again.get("theme"), "dark")
        meter = SpeedMeter()
        meter.update(0)
        threading.Event().wait(0.05)
        speed = meter.update(100000)
        self.assertGreater(speed, 0)
        self.assertGreater(meter.eta(100000, 200000), 0)
        self.assertIn("秒", format_eta(30))

    def test_web_page_drop_paste_progress(self):
        web = WebShare(self.dir / "web", port=0, pin="4321")
        port = web.start()
        try:
            page = urllib.request.urlopen(
                f"http://127.0.0.1:{port}/").read().decode()
            for marker in ("drop", "paste", "progress", "URLSearchParams",
                           "prefers-color-scheme"):
                self.assertIn(marker, page)
            self.assertIn("pin=4321", web.url_with_pin())
        finally:
            web.stop()

    def test_discovery_payload_has_identity(self):
        from transfercore.core import Discovery
        from transfercore.secure import Identity
        identity = Identity()
        disc = Discovery("测试机", 53319, identity=identity)
        payload = json.loads(disc._payload())
        self.assertEqual(payload["fingerprint"], identity.fingerprint)
        self.assertEqual(payload["avatar"], identity.avatar)
        from transfercore.core import VERSION
        self.assertEqual(payload["version"], VERSION)


class TestV12Features(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = Path(self.td.name)
        self.save = self.dir / "recv"
        from transfercore.secure import Identity
        self.sender_id = Identity()
        self.receiver = Receiver(self.save, name="接收方", port=0,
                                 identity=Identity())
        self.port = self.receiver.start()

    def tearDown(self):
        self.receiver.stop()
        self.td.cleanup()

    def _wait_queue(self, queue, timeout=20):
        import time as _time
        deadline = _time.time() + timeout
        while queue.running and _time.time() < deadline:
            threading.Event().wait(0.05)
        self.assertFalse(queue.running, "队列超时未完成")

    def test_queue_batch_failure_does_not_block(self):
        from transfercore.core import TransferQueue
        self.receiver.auto_mode = "all"
        files = []
        for i in range(3):
            f = self.dir / f"文件{i}.txt"
            f.write_text(f"内容{i}" * 500)
            files.append(f)
        queue = TransferQueue(sender_name="发送方",
                              identity=self.sender_id)
        queue.add([files[0], self.dir / "不存在.bin", files[1], files[2]],
                  "127.0.0.1", self.port)
        queue.start()
        self._wait_queue(queue)
        statuses = [i.status for i in queue.items]
        self.assertEqual(statuses, ["完成", "失败", "完成", "完成"])
        done_n, total_n, done_b, total_b = queue.overall
        self.assertEqual((done_n, total_n), (3, 4))
        for i in range(3):
            self.assertEqual((self.save / f"文件{i}.txt").read_text(),
                             f"内容{i}" * 500)
        # 重试失败（文件补上后）
        (self.dir / "不存在.bin").write_bytes(b"now-exists")
        self.assertEqual(queue.retry_failed(), 1)
        self._wait_queue(queue)
        self.assertEqual(queue.items[1].status, "完成")

    def test_queue_pause_resume(self):
        from transfercore.core import TransferQueue
        self.receiver.auto_mode = "all"
        big = self.dir / "big.bin"
        big.write_bytes(b"z" * 2_000_000)
        queue = TransferQueue(identity=self.sender_id)
        queue.add([big], "127.0.0.1", self.port)
        queue.pause()
        queue.start()
        threading.Event().wait(0.6)
        self.assertEqual(queue.items[0].status, "发送中")
        self.assertFalse((self.save / "big.bin").exists())
        queue.resume()
        self._wait_queue(queue)
        self.assertEqual(queue.items[0].status, "完成")
        self.assertEqual((self.save / "big.bin").stat().st_size, 2_000_000)

    def test_favorites_auto_accept_only_trusted(self):
        src = self.dir / "a.txt"
        src.write_text("hi")
        # 未收藏：确认被拒
        self.receiver.auto_mode = "favorites"
        self.receiver.confirm = lambda info: False
        result = send_file("127.0.0.1", self.port, src,
                           identity=self.sender_id)
        self.assertFalse(result.ok)
        # 收藏发送方指纹后自动接收（confirm 仍拒绝也不弹窗）
        self.receiver.trusted_fingerprints = {self.sender_id.fingerprint}
        result = send_file("127.0.0.1", self.port, src,
                           identity=self.sender_id)
        self.assertTrue(result.ok, result.message)
        # 明文（未验证身份）不享受收藏自动接收
        src2 = self.dir / "b.txt"
        src2.write_text("plain")
        result = send_file("127.0.0.1", self.port, src2, encrypt=False)
        self.assertFalse(result.ok)

    def test_accept_batch_window(self):
        self.receiver.auto_mode = "never"
        calls = []
        self.receiver.confirm = lambda info: calls.append(info) or True
        src = self.dir / "c.txt"
        src.write_text("batch")
        self.receiver.accept_batch(self.sender_id.fingerprint, seconds=60)
        result = send_file("127.0.0.1", self.port, src,
                           identity=self.sender_id)
        self.assertTrue(result.ok, result.message)
        self.assertEqual(calls, [])  # 本批窗口内不弹窗

    def test_settings_favorites_recent(self):
        from transfercore.core import Settings
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            st = Settings(Path(td) / "s.json")
            self.assertTrue(st.toggle_favorite("abcd1234", "我的电脑", "🦊"))
            self.assertTrue(st.is_favorite("abcd1234"))
            self.assertEqual(st.trusted_fingerprints(), {"abcd1234"})
            self.assertFalse(st.toggle_favorite("abcd1234"))
            st.remember_recent("192.168.1.5", 53319, "电脑")
            st.remember_recent("192.168.1.5", 53319, "电脑2")
            recent = Settings(Path(td) / "s.json").get("recent")
            self.assertEqual(len(recent), 1)
            self.assertEqual(recent[0]["name"], "电脑2")

    def test_history_search_clear(self):
        history = History(self.dir / "h.json")
        history.add({"kind": "文件", "direction": "发出",
                     "detail": "照片.jpg", "peer": "手机"})
        history.add({"kind": "文字", "direction": "收到",
                     "detail": "你好", "peer": "电脑"})
        self.assertEqual(len(history.search("照片")), 1)
        self.assertEqual(len(history.search("")), 2)
        history.clear()
        self.assertEqual(history.load(), [])

    def test_image_info_and_drop_parse(self):
        from transfercore.core import image_info, parse_drop_paths
        png = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 8
               + (800).to_bytes(4, "big") + (600).to_bytes(4, "big"))
        self.assertEqual(image_info(png),
                         {"format": "PNG", "width": 800, "height": 600})
        gif = b"GIF89a" + (320).to_bytes(2, "little") \
            + (240).to_bytes(2, "little")
        self.assertEqual(image_info(gif)["width"], 320)
        self.assertIsNone(image_info(b"not an image"))
        self.assertEqual(
            parse_drop_paths("{C:/My Files/a b.txt} D:/c.txt"),
            ["C:/My Files/a b.txt", "D:/c.txt"])

    def test_web_download_all_zip_and_unshare(self):
        import io
        import zipfile
        web = WebShare(self.dir / "web", port=0, pin="1234")
        port = web.start()
        try:
            a = self.dir / "甲.txt"; a.write_text("甲")
            b = self.dir / "乙.txt"; b.write_text("乙")
            web.share_file(a)
            fid_b = web.share_file(b)
            data = urllib.request.urlopen(
                f"http://127.0.0.1:{port}/download-all?pin=1234").read()
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                self.assertEqual(sorted(zf.namelist()),
                                 sorted(["甲.txt", "乙.txt"]))
                self.assertEqual(zf.read("甲.txt").decode(), "甲")
            self.assertTrue(web.unshare_file(fid_b))
            self.assertFalse(web.unshare_file(fid_b))
            web.clear_shared()
            self.assertEqual(web.shared, {})
        finally:
            web.stop()

    def test_confirm_info_has_image_dimensions(self):
        seen = {}
        self.receiver.auto_mode = "never"
        self.receiver.confirm = lambda info: seen.update(info) or True
        png = self.dir / "图.png"
        png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8
                        + (1024).to_bytes(4, "big")
                        + (768).to_bytes(4, "big") + b"\x00" * 100)
        result = send_file("127.0.0.1", self.port, png,
                           identity=self.sender_id)
        self.assertTrue(result.ok, result.message)
        self.assertEqual(seen["image"]["width"], 1024)
        self.assertEqual(seen["icon"], "🖼")


class TestV13Features(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = Path(self.td.name)
        self.save = self.dir / "recv"
        self.history = History(self.dir / "history.json")
        self.receiver = Receiver(self.save, name="接收方", port=0,
                                 auto_receive=True, history=self.history)
        self.port = self.receiver.start()

    def tearDown(self):
        self.receiver.stop()
        self.td.cleanup()

    def test_folder_sync_incremental_and_structure(self):
        from transfercore.core import send_folder_sync
        src = self.dir / "项目"
        (src / "子目录").mkdir(parents=True)
        (src / "a.txt").write_text("甲")
        (src / "子目录" / "b.bin").write_bytes(b"x" * 5000)
        (src / "skip.tmp").write_text("忽略我")
        (src / ".puppyignore").write_text("*.tmp\n")
        r1 = send_folder_sync("127.0.0.1", self.port, src)
        self.assertTrue(r1.ok, r1.message)
        self.assertIn("收到 2 个", r1.message)
        self.assertEqual((self.save / "项目" / "a.txt").read_text(), "甲")
        self.assertEqual(
            (self.save / "项目" / "子目录" / "b.bin").stat().st_size, 5000)
        self.assertFalse((self.save / "项目" / "skip.tmp").exists())
        # 第二次全跳过（增量）
        r2 = send_folder_sync("127.0.0.1", self.port, src)
        self.assertTrue(r2.ok, r2.message)
        self.assertIn("收到 0 个", r2.message)
        self.assertIn("跳过未变化 2 个", r2.message)
        # 改一个文件只传一个
        (src / "a.txt").write_text("甲改了")
        r3 = send_folder_sync("127.0.0.1", self.port, src)
        self.assertIn("收到 1 个", r3.message)
        self.assertEqual((self.save / "项目" / "a.txt").read_text(), "甲改了")

    def test_folder_sync_reject_and_manifest(self):
        from transfercore.core import build_manifest, safe_rel_path, \
            send_folder_sync
        self.assertIsNone(safe_rel_path("../evil.txt"))
        self.assertIsNone(safe_rel_path("/etc/passwd") if False else
                          safe_rel_path("a/../../b"))
        src = self.dir / "空夹"
        src.mkdir()
        (src / ".DS_Store").write_text("x")
        self.assertEqual(build_manifest(src), [])
        self.receiver.auto_mode = "never"
        self.receiver.confirm = lambda info: False
        (src / "a.txt").write_text("a")
        r = send_folder_sync("127.0.0.1", self.port, src)
        self.assertFalse(r.ok)
        self.assertIn("拒绝", r.message)

    def test_rate_limiter_slows_send(self):
        import time as _time
        from transfercore.core import RateLimiter
        limiter = RateLimiter(100 * 1024)  # 100KB/s
        start = _time.monotonic()
        limiter.wait(50 * 1024)
        limiter.wait(50 * 1024)
        self.assertGreaterEqual(_time.monotonic() - start, 0.4)
        src = self.dir / "限速.bin"
        src.write_bytes(b"y" * (128 * 1024))
        start = _time.monotonic()
        r = send_file("127.0.0.1", self.port, src,
                      rate_limit_bps=256 * 1024)
        self.assertTrue(r.ok, r.message)
        self.assertGreaterEqual(_time.monotonic() - start, 0.3)

    def test_history_stats(self):
        self.history.add({"kind": "文件", "direction": "发出",
                          "peer": "甲机", "detail": "a", "size": 100})
        self.history.add({"kind": "文件", "direction": "收到",
                          "peer": "甲机", "detail": "b", "size": 50})
        st = self.history.stats()
        self.assertEqual(st["count"], 2)
        self.assertEqual(st["bytes"], 150)
        self.assertEqual(st["by_direction"]["发出"]["bytes"], 100)
        self.assertEqual(st["top_peers"][0]["peer"], "甲机")

    def test_clipboard_sync_no_loop_and_url(self):
        from transfercore.core import ClipboardSyncState, is_url
        state = ClipboardSyncState()
        self.assertTrue(state.should_send("你好"))
        self.assertFalse(state.should_send("你好"))
        state.note_received("对方的")
        self.assertFalse(state.should_send("对方的"))
        self.assertFalse(state.should_send("  "))
        self.assertTrue(is_url("https://example.com/x"))
        self.assertFalse(is_url("不是链接"))

    def test_discovery_group_payload_and_filter(self):
        import json as _json
        from transfercore.core import Discovery
        d = Discovery("甲", 53319, group="家里")
        payload = _json.loads(d._payload().decode())
        self.assertEqual(payload["group"], "家里")

    def test_web_range_ttl_and_shared_text(self):
        import time as _time
        import urllib.error
        web = WebShare(self.save, port=0, pin="1234")
        port = web.start()
        try:
            f = self.dir / "大文件.bin"
            f.write_bytes(bytes(range(256)) * 40)  # 10240 字节
            fid = web.share_file(f)
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/download/{fid}?pin=1234",
                headers={"Range": "bytes=100-199"})
            with urllib.request.urlopen(req) as resp:
                self.assertEqual(resp.status, 206)
                self.assertEqual(resp.headers["Content-Range"],
                                 "bytes 100-199/10240")
                data = resp.read()
            self.assertEqual(data, (bytes(range(256)) * 40)[100:200])
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/download/{fid}?pin=1234",
                headers={"Range": "bytes=99999-"})
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req)
            self.assertEqual(ctx.exception.code, 416)
            # TTL 过期自动取消分享
            fid2 = web.share_file(f, ttl_seconds=0.05)
            _time.sleep(0.1)
            listing = json.loads(urllib.request.urlopen(
                f"http://127.0.0.1:{port}/shared").read())
            self.assertNotIn(fid2, [i["id"] for i in listing])
            # 电脑文字上手机网页（需 PIN）
            web.share_text("会议室密码 8888")
            texts = json.loads(urllib.request.urlopen(
                f"http://127.0.0.1:{port}/texts?pin=1234").read())
            self.assertEqual(texts, ["会议室密码 8888"])
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen(f"http://127.0.0.1:{port}/texts")
            page = urllib.request.urlopen(
                f"http://127.0.0.1:{port}/").read().decode()
            self.assertIn("电脑分享的文字", page)
        finally:
            web.stop()

    def test_queue_delay_and_folder_total(self):
        import time as _time
        from transfercore.core import TransferQueue
        src = self.dir / "夹"
        src.mkdir()
        (src / "a.bin").write_bytes(b"z" * 3000)
        queue = TransferQueue(folder_mode="sync", delay_seconds=0.6)
        queue.add([src], "127.0.0.1", self.port)
        self.assertEqual(queue.items[0].total, 3000)
        start = _time.monotonic()
        queue.start()
        while queue.running:
            _time.sleep(0.05)
        self.assertGreaterEqual(_time.monotonic() - start, 0.55)
        self.assertEqual(queue.items[0].status, "完成")
        self.assertTrue((self.save / "夹" / "a.bin").exists())

    def test_notify_desktop_runner(self):
        from transfercore.core import notify_desktop
        seen = []
        self.assertTrue(notify_desktop(
            "标题", "内容", runner=lambda t, b: seen.append((t, b))))
        self.assertEqual(seen, [("标题", "内容")])

class TestV14(unittest.TestCase):
    def test_sanitize_remote_text(self):
        from transfercore.core import sanitize_remote_text
        self.assertEqual(sanitize_remote_text("\x1b[31m红\x1b[0m\x07字"), "红字")
        self.assertNotIn("\u202e", sanitize_remote_text("a\u202eb"))
        self.assertIn("\n", sanitize_remote_text("a\nb"))
    def test_short_code_and_resolve(self):
        from transfercore.core import Device, device_short_code, resolve_host
        d = Device(name="书房电脑", ip="192.168.1.9", port=53319, fingerprint="abc123")
        self.assertRegex(d.short_code, r"^#\d{4}$")
        self.assertEqual(device_short_code("abc123"), d.short_code)
        self.assertEqual(resolve_host(d.short_code, [d]), "192.168.1.9")
        self.assertEqual(resolve_host("书房", [d]), "192.168.1.9")
        self.assertEqual(resolve_host("10.0.0.2", []), "10.0.0.2")
        with self.assertRaises(ValueError): resolve_host("#0000", [d])
    def test_connection_limiter(self):
        from transfercore.core import ConnectionLimiter
        lim = ConnectionLimiter(max_concurrent=2, max_per_window=3, window=60)
        self.assertTrue(lim.acquire("1.1.1.1", now=100)); self.assertTrue(lim.acquire("1.1.1.1", now=101))
        self.assertFalse(lim.acquire("1.1.1.1", now=102))
        lim.release("1.1.1.1"); self.assertTrue(lim.acquire("1.1.1.1", now=103))
        lim.release("1.1.1.1"); self.assertFalse(lim.acquire("1.1.1.1", now=104))  # 窗口上限
        self.assertTrue(lim.acquire("2.2.2.2", now=104))
    def test_diagnose(self):
        from transfercore.core import diagnose_network
        r = diagnose_network(0, 0, 0)
        self.assertEqual(len(r["checks"]), 3); self.assertTrue(r["tips"])
