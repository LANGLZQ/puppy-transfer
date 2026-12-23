"""小狗传文件命令行。"""
from __future__ import annotations

import argparse
import socket
import sys
import threading
from pathlib import Path

from .core import (DISCOVERY_PORT, TRANSFER_PORT, VERSION, WEB_PORT, Discovery,
                   History, Receiver, WebShare, default_save_dir,
                   Settings, SpeedMeter, TransferQueue, discover_once,
                   discover_subnet, format_eta,
                   human_size,
                   local_ip, send_path, send_text,
                   diagnose_network, resolve_host)
from .qr import qr_ascii
from .secure import load_or_create_identity, pretty_fingerprint


def _progress(done, total, speed=0):
    pct = done * 100 // total if total else 100
    eta = format_eta((total - done) / speed) if speed > 0 else ""
    print(f"\r  {human_size(done)} / {human_size(total)}（{pct}%）"
          f" {human_size(speed)}/s {eta}   ", end="", flush=True)
    if done >= total:
        print()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="puppy-transfer",
                                     description="小狗传文件：局域网互传")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("version", help="看版本号")
    p = sub.add_parser("discover", help="发现局域网里的设备")
    p.add_argument("--timeout", type=float, default=4)
    p.add_argument("--scan", action="store_true",
                   help="广播找不到时扫描子网兜底")
    p = sub.add_parser("serve", help="接收模式（同时开手机网页）")
    p.add_argument("--name", default=None)
    p.add_argument("--port", type=int, default=TRANSFER_PORT)
    p.add_argument("--web-port", type=int, default=WEB_PORT)
    p.add_argument("--save-dir", default=str(default_save_dir()))
    p.add_argument("--auto", action="store_true", help="全部自动接收")
    p.add_argument("--auto-mode", choices=("never", "favorites", "all"),
                   default=None,
                   help="自动接收三档：never 每次确认/favorites 仅收藏/all 全部")
    p.add_argument("--no-pin", action="store_true", help="手机网页不要 PIN")
    p.add_argument("--share", nargs="*", default=[],
                   help="分享给手机下载的文件")
    p.add_argument("--share-text", default="",
                   help="分享到手机网页的文字（手机点复制）")
    p.add_argument("--share-ttl-min", type=float, default=0,
                   help="分享链接过期分钟数（0=不过期）")
    p.add_argument("--group", default=None,
                   help="群组码：只发现同组设备")
    p = sub.add_parser("send", help="发送文件到 IP / #短码 / 设备名")
    p.add_argument("host")
    p.add_argument("files", nargs="+")
    p.add_argument("--port", type=int, default=TRANSFER_PORT)
    p.add_argument("--name", default=None)
    p.add_argument("--no-encrypt", action="store_true",
                   help="明文发送（默认加密，仅调试/旧版用）")
    p.add_argument("--retries", type=int, default=2,
                   help="断线自动重试次数（默认 2，断点续传）")
    p.add_argument("--limit-kbps", type=float, default=0,
                   help="发送限速 KB/s（0=不限，不占满 Wi-Fi）")
    p.add_argument("--sync", action="store_true",
                   help="文件夹增量同步（保留结构、只传变化）")
    p.add_argument("--delay", type=float, default=0,
                   help="定时发送：延迟多少秒后开始")
    p = sub.add_parser("text", help="发送文字到 IP / #短码 / 设备名")
    p.add_argument("host")
    p.add_argument("text")
    p.add_argument("--port", type=int, default=TRANSFER_PORT)
    p.add_argument("--name", default=None)
    p.add_argument("--no-encrypt", action="store_true",
                   help="明文发送（默认加密）")
    p = sub.add_parser("history", help="看传输历史")
    p.add_argument("--search", default="", help="按关键词搜索")
    p.add_argument("--clear", action="store_true", help="清空历史")
    p.add_argument("--stats", action="store_true", help="历史统计")
    p = sub.add_parser("favorites", help="看收藏的信任设备")
    sub.add_parser("diagnose", help="网络/防火墙诊断：找不到设备时先跑这个")
    sub.add_parser("gui", help="打开图形界面")
    args = parser.parse_args(argv)

    if args.cmd in (None, "gui"):
        from .gui import run_gui
        return run_gui()
    if args.cmd == "version":
        print(f"小狗传文件 v{VERSION}")
        return 0
    if args.cmd == "discover":
        print("正在发现设备（同一 Wi-Fi 下运行小狗传文件的设备）…")
        devices = discover_once(timeout=args.timeout)
        if not devices and args.scan:
            print('广播没找到，扫描子网兜底…')
            devices = discover_subnet()
        if not devices:
            print("没发现设备。确认对方已打开小狗传文件、连同一个 Wi-Fi，"
                  "且路由器没开 AP 隔离。")
            return 1
        for d in devices:
            fp = pretty_fingerprint(d.fingerprint) if d.fingerprint else "旧版"
            print(f"  {d.label}  {d.short_code}  {d.ip}:{d.port}  指纹 {fp}"
                  f"{'  v' + d.version if d.version else ''}")
        return 0
    if args.cmd == "diagnose":
        r = diagnose_network()
        print(f"本机 {r['hostname']}  IP {r['local_ip']}")
        for ch in r["checks"]:
            print(f"  {'✅' if ch['ok'] else '❌'} {ch['label']} {ch['port']}：{ch['detail']}")
        print(f"  {'✅' if r['broadcast_ok'] else '❌'} UDP 广播发送")
        for tip in r["tips"]: print(f"  💡 {tip}")
        return 0 if all(ch["ok"] for ch in r["checks"]) else 1
    if args.cmd in ("send", "text") and not all(ch.isdigit() or ch == "." for ch in args.host.strip()):
        try:
            args.host = resolve_host(args.host, discover_once(timeout=4))
        except ValueError as e:
            print(e); return 1
    identity = load_or_create_identity()
    nickname = getattr(args, "name", None) or Settings().get("nickname") \
        or socket.gethostname()
    if args.cmd == "history":
        history = History()
        if args.clear:
            history.clear()
            print("历史已清空")
            return 0
        if args.stats:
            st = history.stats()
            print(f"共 {st['count']} 条，{human_size(st['bytes'])}")
            for direction, bucket in st["by_direction"].items():
                print(f"  {direction}：{bucket['count']} 次，"
                      f"{human_size(bucket['bytes'])}")
            for item in st["top_peers"]:
                print(f"  常联系：{item['peer']}（{item['count']} 次）")
            return 0
        items = history.search(args.search) if args.search \
            else history.load()
        if not items:
            print("暂无历史记录")
            return 0
        for item in items[:50]:
            lock = "🔒" if item.get("encrypted") else ""
            print(f"{item.get('time', '')} {item.get('kind', '')} "
                  f"{item.get('direction', '')}{lock} "
                  f"{item.get('peer', '')} {item.get('detail', '')}")
        return 0
    if args.cmd == "favorites":
        favs = Settings().favorites()
        if not favs:
            print("暂无收藏设备（在图形界面里点 ⭐ 收藏）")
            return 0
        for fav in favs:
            print(f"{fav.get('avatar', '🐶')} {fav.get('name', '')}  "
                  f"指纹 {pretty_fingerprint(fav.get('fingerprint', ''))}")
        return 0
    if args.cmd == "send":
        # 队列批量发送：单个失败不卡住后面，最后汇总
        queue = TransferQueue(
            sender_name=nickname, history=History(), identity=identity,
            rate_limit_bps=args.limit_kbps * 1024,
            folder_mode="sync" if args.sync else "zip",
            delay_seconds=args.delay)
        if args.no_encrypt:
            # 明文模式逐个直发（队列默认加密）
            ok = True
            for file in args.files:
                print(f"发送 {file} → {args.host} …")
                result = send_path(
                    args.host, args.port, Path(file),
                    folder_mode="sync" if args.sync else "zip",
                    sender_name=nickname, progress=_progress,
                    history=History(), identity=identity, encrypt=False,
                    retries=args.retries,
                    rate_limit_bps=args.limit_kbps * 1024)
                print(("✅ " if result.ok else "❌ ") + result.message)
                ok = ok and result.ok
            return 0 if ok else 1
        queue.add([Path(f) for f in args.files], args.host, args.port)
        queue.start()
        while queue.running:
            done_n, total_n, done_b, total_b = queue.overall
            print(f"\r队列 {done_n}/{total_n} · {human_size(done_b)} / "
                  f"{human_size(total_b)}   ", end="", flush=True)
            threading.Event().wait(0.3)
        print()
        ok = True
        for item in queue.items:
            print(("✅ " if item.status == "完成" else "❌ ")
                  + f"{item.name} {item.status} {item.message}")
            ok = ok and item.status == "完成"
        return 0 if ok else 1
    if args.cmd == "text":
        result = send_text(args.host, args.port, args.text,
                           sender_name=nickname, history=History(),
                           identity=identity,
                           encrypt=not args.no_encrypt)
        print(("✅ " if result.ok else "❌ ") + result.message)
        return 0 if result.ok else 1
    if args.cmd == "serve":
        save_dir = Path(args.save_dir)
        history = History()
        meter = SpeedMeter()

        def confirm(info):
            answer = input(f"收到来自 {info['from']}（{info['ip']}）的文件 "
                           f"{info['name']}（{human_size(info['size'])}），"
                           f"接收吗？[y/N] ").strip().lower()
            return answer in ("y", "yes")

        settings = Settings()
        auto_mode = args.auto_mode or ("all" if args.auto else
                                       settings.get("auto_mode")
                                       or "never")
        receiver = Receiver(
            save_dir, name=nickname, port=args.port, identity=identity,
            auto_mode=auto_mode,
            trusted_fingerprints=settings.trusted_fingerprints(),
            confirm=confirm,
            on_text=lambda t, who: print(f"\n💬 {who} 发来文字：{t}"),
            on_progress=lambda d, t, n: _progress(
                d, t, meter.update(d)), history=history)
        port = receiver.start()
        discovery = Discovery(
            nickname, port, discovery_port=DISCOVERY_PORT,
            identity=identity,
            group=args.group if args.group is not None
            else (settings.get("group") or ""))
        discovery.start()
        web = WebShare(save_dir, port=args.web_port,
                       pin="" if args.no_pin else None,
                       on_text=lambda t, who: print(f"\n💬 手机发来文字：{t}"),
                       on_upload=lambda p: print(f"\n📥 手机上传了 {p.name}"),
                       history=history)
        for file in args.share:
            if Path(file).is_file():
                web.share_file(Path(file),
                               ttl_seconds=args.share_ttl_min * 60)
        if args.share_text:
            web.share_text(args.share_text)
        web.start()
        print(f"{identity.avatar} 小狗传文件接收中：{nickname}"
              f"（{local_ip()}:{port}）")
        print(f"   指纹：{pretty_fingerprint(identity.fingerprint)}"
              "（对方核对/收藏用）")
        print(f"   保存目录：{save_dir}")
        print(f"   手机浏览器打开：{web.url()}"
              + (f"  PIN：{web.pin}" if web.pin else "（无 PIN）"))
        try:
            print("   手机扫码打开（自动填 PIN）：")
            print(qr_ascii(web.url_with_pin()))
        except ValueError:
            pass
        print("   按 Ctrl+C 退出")
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            print("\n已退出")
        finally:
            discovery.stop()
            receiver.stop()
            web.stop()
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
