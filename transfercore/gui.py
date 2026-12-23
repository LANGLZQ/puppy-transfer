"""小狗传文件图形界面（tkinter，深/浅一致，设置持久化）。

v1.3：文件夹增量同步、限速、剪贴板同步、设备分组、历史统计、
完成通知、多设备发送、传输中关窗警告（见 RESEARCH.md）。
v1.2：待发送篮+传输队列、收藏设备与自动接收
三档、历史搜索/重发、剪贴板图片、速度曲线、拖拽（装了 tkinterdnd2
时启用）、分享管理、收到图片预览。
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
from pathlib import Path
from tkinter import (BOTH, END, LEFT, RIGHT, X, BooleanVar, Canvas, Listbox,
                     PhotoImage, StringVar, Tk, Toplevel, filedialog,
                     messagebox, ttk)

from .core import (TRANSFER_PORT, VERSION, ClipboardSyncState, Discovery,
                   History, Receiver, Settings, SpeedMeter, TransferQueue,
                   WebShare, default_save_dir, file_icon, format_eta,
                   human_size, image_info_of_file, is_url, local_ip,
                   notify_desktop, parse_drop_paths, save_clipboard_image,
                   send_text)
from .qr import qr_ppm_bytes
from .secure import load_or_create_identity, pretty_fingerprint

LIGHT = {"bg": "#f6f7f9", "fg": "#222222", "accent": "#2f7cf6"}
DARK = {"bg": "#1e1f24", "fg": "#eeeeee", "accent": "#5b9bff"}

try:  # 可选依赖：装了才有系统拖拽，没有也不影响其他功能
    from tkinterdnd2 import DND_FILES, TkinterDnD
    _Root = TkinterDnD.Tk
except Exception:  # noqa: BLE001
    DND_FILES = None
    _Root = Tk


def _open_path(path: Path) -> None:
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)  # noqa: S606
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except OSError:
        pass


def run_gui() -> int:
    root = _Root()
    root.title(f"🐶 小狗传文件 v{VERSION}")
    root.geometry("980x780")
    root.minsize(760, 560)

    settings = Settings()
    identity = load_or_create_identity()
    name = settings.get("nickname") or socket.gethostname()
    save_dir = Path(settings.get("save_dir") or default_save_dir())
    history = History()
    state = {"dark": settings.get("theme") == "dark", "devices": [],
             "meter": SpeedMeter(), "name": name, "basket": [],
             "history_items": []}
    status = StringVar(value="启动中…")
    web_info = StringVar(value="")
    progress_var = StringVar(value="")
    basket_var = StringVar(value="待发送篮为空")
    auto_mode_var = StringVar(value=settings.get("auto_mode") or "never")
    rate_var = StringVar(value=str(int(settings.get("rate_limit_kbps")
                                       or 0)))
    sync_var = BooleanVar(value=bool(settings.get("folder_sync", True)))
    clip_sync_var = BooleanVar(value=bool(settings.get("clipboard_sync")))
    notify_var = BooleanVar(value=bool(settings.get("notify", True)))
    group_var = StringVar(value=settings.get("group") or "")
    stats_var = StringVar(value="")
    clip_state = ClipboardSyncState()

    def set_status(text):
        root.after(0, status.set, text)

    def show_progress(done, total, label):
        speed = state["meter"].update(done)
        eta = format_eta(state["meter"].eta(done, total))
        pct = done * 100 // total if total else 100
        root.after(0, lambda: (
            progress_bar.config(value=pct),
            progress_var.set(
                f"{label} {human_size(done)} / {human_size(total)}"
                f"（{pct}%） {human_size(speed)}/s {eta}"),
            draw_curve()))

    def draw_curve():
        samples = state["meter"].samples
        curve.delete("all")
        if len(samples) < 2:
            return
        w = max(curve.winfo_width(), 200)
        h = 40
        peak = max(s for _, s in samples) or 1
        points = []
        for i, (_, speed) in enumerate(samples):
            points += [i * w / max(len(samples) - 1, 1),
                       h - 3 - speed / peak * (h - 8)]
        curve.create_line(*points, fill="#2f7cf6", width=2)
        curve.create_text(4, 8, anchor="w",
                          text=f"峰值 {human_size(peak)}/s",
                          fill="#888888", font=("", 8))

    # ---- 接收确认（含本批全部接受、图片尺寸）----
    def confirm(info):
        answer, done = {}, threading.Event()

        def ask():
            win = Toplevel(root)
            win.title("收到文件")
            lock = "🔒 加密传输" if info.get("encrypted") \
                else "⚠️ 明文（对方旧版）"
            fp = pretty_fingerprint(info["fingerprint"]) \
                if info.get("fingerprint") else "无"
            img = info.get("image")
            img_line = (f"\n🖼 {img['format']} {img['width']}×"
                        f"{img['height']}") if img else ""
            ttk.Label(win, padding=12, wraplength=420, text=(
                f"{info.get('avatar', '🐶')} {info['from']}（{info['ip']}）"
                f"发来文件\n{info.get('icon', '📄')} {info['name']}"
                f"（{human_size(info['size'])}）{img_line}\n"
                f"{lock} · 指纹 {fp}")).pack()
            row = ttk.Frame(win, padding=8)
            row.pack(fill=X)

            def choose(value):
                answer["ok"] = value
                if value == "batch":
                    receiver.accept_batch(info.get("fingerprint", ""))
                    answer["ok"] = True
                done.set()
                win.destroy()
            ttk.Button(row, text="接收",
                       command=lambda: choose(True)).pack(side=LEFT)
            if info.get("fingerprint"):
                ttk.Button(row, text="本批全部接受（2分钟）",
                           command=lambda: choose("batch")).pack(
                               side=LEFT, padx=4)
            ttk.Button(row, text="拒绝",
                       command=lambda: choose(False)).pack(side=RIGHT)
            win.protocol("WM_DELETE_WINDOW", lambda: choose(False))
        root.after(0, ask)
        done.wait(timeout=120)
        return bool(answer.get("ok"))

    def on_text(text, who):
        clip_state.note_received(text)
        if clip_sync_var.get():
            root.after(0, lambda: (root.clipboard_clear(),
                                   root.clipboard_append(text)))
        set_status(f"💬 {who} 发来文字：{text[:60]}"
                   + ("（已同步到剪贴板）" if clip_sync_var.get() else ""))

        def show():
            win = Toplevel(root)
            win.title("收到文字")
            ttk.Label(win, text=f"{who}：", padding=8).pack(anchor="w")
            ttk.Label(win, text=text, wraplength=420, padding=8).pack()
            row = ttk.Frame(win, padding=8)
            row.pack(fill=X)

            def copy():
                root.clipboard_clear()
                root.clipboard_append(text)
                set_status("已复制到剪贴板")
            ttk.Button(row, text="📋 复制", command=copy).pack(side=LEFT)
            if is_url(text.strip()):
                ttk.Button(row, text="🔗 打开链接",
                           command=lambda: _open_path(text.strip())
                           ).pack(side=LEFT, padx=4)
            ttk.Button(row, text="关闭", command=win.destroy).pack(side=RIGHT)
        root.after(0, show)

    def on_file(final: Path, info):
        set_status(f"✅ 已收到 {final.name}，保存到 {final.parent}"
                   "（历史里可打开位置）")
        if notify_var.get():
            notify_desktop("小狗传文件", f"已收到 {final.name}")
        root.after(0, lambda: refresh_history())
        img = image_info_of_file(final)
        if img and img["format"] in ("PNG", "GIF"):
            def preview():
                try:
                    photo = PhotoImage(file=str(final))
                    factor = max(photo.width() // 320,
                                 photo.height() // 240, 1)
                    if factor > 1:
                        photo = photo.subsample(factor)
                    win = Toplevel(root)
                    win.title(f"收到图片 {final.name}")
                    label = ttk.Label(win, image=photo)
                    label.image = photo
                    label.pack()
                    ttk.Label(win, text=f"{img['format']} "
                                        f"{img['width']}×{img['height']}"
                                        ).pack()
                    ttk.Button(win, text="打开所在文件夹",
                               command=lambda: _open_path(final.parent)
                               ).pack(pady=6)
                except Exception:  # noqa: BLE001 - 预览失败不影响接收
                    pass
            root.after(0, preview)

    receiver = Receiver(
        save_dir, name=name, port=TRANSFER_PORT, identity=identity,
        auto_mode=auto_mode_var.get(),
        trusted_fingerprints=settings.trusted_fingerprints(),
        confirm=confirm, on_text=on_text, on_file=on_file,
        on_progress=lambda d, t, n: show_progress(d, t, f"接收 {n}"),
        history=history)
    try:
        port = receiver.start()
    except OSError as exc:
        messagebox.showerror("启动失败",
                             f"端口 {TRANSFER_PORT} 被占用，可能已开了一个"
                             f"小狗传文件。\n{exc}")
        return 1
    discovery = Discovery(name, port, identity=identity,
                          group=group_var.get())
    discovery.start()
    web = WebShare(save_dir, on_text=on_text,
                   on_upload=lambda p: set_status(f"📥 手机上传了 {p.name}"),
                   history=history)
    web.start()
    web_info.set(f"手机扫码或打开 {web.url()}  PIN：{web.pin}")

    queue = TransferQueue(sender_name=name, history=history,
                          identity=identity,
                          on_update=lambda q: root.after(0, refresh_queue))

    # ---- 布局 ----
    top = ttk.Frame(root, padding=10)
    top.pack(fill=X)
    title_label = ttk.Label(
        top, text=f"{identity.avatar} {name}（{local_ip()}:{port}）"
                  f"  指纹 {pretty_fingerprint(identity.fingerprint)}",
        font=("", 12, "bold"))
    title_label.pack(side=LEFT)
    theme_btn = ttk.Button(top, text="🌙 深色")
    theme_btn.pack(side=RIGHT)
    nick_btn = ttk.Button(top, text="✏️ 改昵称")
    nick_btn.pack(side=RIGHT, padx=4)

    body = ttk.Frame(root, padding=(10, 0, 10, 6))
    body.pack(fill=BOTH, expand=True)
    left = ttk.LabelFrame(body, text="附近设备（同一 Wi-Fi）", padding=8)
    left.pack(side=LEFT, fill=BOTH, expand=True)
    device_list = ttk.Treeview(left, columns=("ip", "fp"),
                               show="tree headings", height=7)
    device_list.heading("#0", text="设备（★=收藏）")
    device_list.heading("ip", text="地址")
    device_list.heading("fp", text="指纹")
    device_list.column("fp", width=80)
    device_list.pack(fill=BOTH, expand=True)
    star_btn = ttk.Button(left, text="⭐ 收藏/取消收藏选中设备")
    star_btn.pack(fill=X, pady=3)
    ttk.Label(left, text="最近设备（双击填入）：").pack(anchor="w")
    recent_list = Listbox(left, height=3)
    recent_list.pack(fill=X)
    manual = ttk.Frame(left)
    manual.pack(fill=X, pady=(6, 0))
    ttk.Label(manual, text="手动 IP：").pack(side=LEFT)
    ip_entry = ttk.Entry(manual, width=16)
    ip_entry.pack(side=LEFT)
    qr_label = ttk.Label(left)
    qr_label.pack(pady=(8, 0))
    ttk.Label(left, text="手机扫码打开网页（自动填 PIN）").pack()
    ttk.Label(left, textvariable=web_info, wraplength=280).pack()
    try:
        qr_image = PhotoImage(data=qr_ppm_bytes(web.url_with_pin(), scale=4))
        qr_label.config(image=qr_image)
        qr_label.image = qr_image
    except Exception:  # noqa: BLE001
        qr_label.config(text=web.url_with_pin())

    right = ttk.Frame(body, padding=(10, 0, 0, 0))
    right.pack(side=RIGHT, fill=BOTH, expand=True)
    basket_box = ttk.LabelFrame(
        right, text="待发送篮（先加文件，再选设备发送）", padding=6)
    basket_box.pack(fill=BOTH, expand=True)
    basket_list = Listbox(basket_box, height=5)
    basket_list.pack(fill=BOTH, expand=True)
    ttk.Label(basket_box, textvariable=basket_var).pack(anchor="w")
    if DND_FILES is None:
        ttk.Label(basket_box, text="提示：pip install tkinterdnd2 后"
                                   "可直接把文件拖进篮子").pack(anchor="w")
    row = ttk.Frame(basket_box)
    row.pack(fill=X, pady=3)
    add_files_btn = ttk.Button(row, text="＋文件")
    add_files_btn.pack(side=LEFT)
    add_folder_btn = ttk.Button(row, text="＋文件夹")
    add_folder_btn.pack(side=LEFT, padx=3)
    clip_img_btn = ttk.Button(row, text="🖼 剪贴板图片")
    clip_img_btn.pack(side=LEFT)
    remove_btn = ttk.Button(row, text="移除")
    remove_btn.pack(side=RIGHT)
    clear_basket_btn = ttk.Button(row, text="清空")
    clear_basket_btn.pack(side=RIGHT, padx=3)
    send_btn = ttk.Button(right, text="📤 发送篮子到选中设备（加密队列）")
    send_btn.pack(fill=X, pady=3)
    send_favs_btn = ttk.Button(right, text="📡 发送篮子到全部在线收藏设备")
    send_favs_btn.pack(fill=X)
    queue_box = ttk.LabelFrame(right, text="传输队列", padding=6)
    queue_box.pack(fill=BOTH, expand=True)
    queue_list = Listbox(queue_box, height=4)
    queue_list.pack(fill=BOTH, expand=True)
    row = ttk.Frame(queue_box)
    row.pack(fill=X, pady=3)
    pause_btn = ttk.Button(row, text="⏸ 暂停")
    pause_btn.pack(side=LEFT)
    resume_btn = ttk.Button(row, text="▶ 继续")
    resume_btn.pack(side=LEFT, padx=3)
    cancel_btn = ttk.Button(row, text="⏹ 取消当前")
    cancel_btn.pack(side=LEFT)
    retry_btn = ttk.Button(row, text="↻ 重试失败")
    retry_btn.pack(side=RIGHT)
    progress_bar = ttk.Progressbar(right, maximum=100)
    progress_bar.pack(fill=X, pady=(6, 2))
    ttk.Label(right, textvariable=progress_var, wraplength=380).pack(
        anchor="w")
    curve = Canvas(right, height=40, highlightthickness=0)
    curve.pack(fill=X)
    row = ttk.Frame(right)
    row.pack(fill=X, pady=3)
    text_entry = ttk.Entry(row)
    text_entry.pack(side=LEFT, fill=X, expand=True)
    text_btn = ttk.Button(row, text="💬 发文字")
    text_btn.pack(side=LEFT, padx=3)
    clip_btn = ttk.Button(row, text="📋 剪贴板文字")
    clip_btn.pack(side=LEFT)
    row = ttk.Frame(right)
    row.pack(fill=X, pady=3)
    ttk.Label(row, text="自动接收：").pack(side=LEFT)
    for value, label in (("never", "每次确认"), ("favorites", "仅收藏"),
                         ("all", "全部")):
        ttk.Radiobutton(row, text=label, value=value,
                        variable=auto_mode_var).pack(side=LEFT)
    row = ttk.Frame(right)
    row.pack(fill=X, pady=3)
    ttk.Label(row, text="限速 KB/s（0不限）：").pack(side=LEFT)
    ttk.Entry(row, textvariable=rate_var, width=8).pack(side=LEFT)
    ttk.Checkbutton(row, text="文件夹增量同步", variable=sync_var
                    ).pack(side=LEFT, padx=4)
    row = ttk.Frame(right)
    row.pack(fill=X, pady=3)
    ttk.Checkbutton(row, text="剪贴板同步（选中设备）",
                    variable=clip_sync_var).pack(side=LEFT)
    ttk.Checkbutton(row, text="完成通知", variable=notify_var
                    ).pack(side=LEFT, padx=4)
    row = ttk.Frame(right)
    row.pack(fill=X, pady=3)
    ttk.Label(row, text="群组码（只看同组）：").pack(side=LEFT)
    ttk.Entry(row, textvariable=group_var, width=12).pack(side=LEFT)
    group_btn = ttk.Button(row, text="应用分组")
    group_btn.pack(side=LEFT, padx=3)
    save_label = ttk.Label(right, text=f"保存到：{save_dir}",
                           wraplength=380)
    save_label.pack(anchor="w")
    row = ttk.Frame(right)
    row.pack(fill=X, pady=3)
    dir_btn = ttk.Button(row, text="📁 保存目录")
    dir_btn.pack(side=LEFT)
    share_btn = ttk.Button(row, text="📱 分享给手机")
    share_btn.pack(side=LEFT, padx=3)
    unshare_btn = ttk.Button(row, text="取消全部分享")
    unshare_btn.pack(side=LEFT)
    share_text_btn = ttk.Button(row, text="💬 文字上手机网页")
    share_text_btn.pack(side=LEFT, padx=3)

    history_box = ttk.LabelFrame(root, text="传输历史（双击重发/打开）",
                                 padding=8)
    history_box.pack(fill=BOTH, padx=10, pady=(0, 6))
    row = ttk.Frame(history_box)
    row.pack(fill=X)
    search_entry = ttk.Entry(row, width=24)
    search_entry.pack(side=LEFT)
    search_btn = ttk.Button(row, text="🔍 搜索")
    search_btn.pack(side=LEFT, padx=3)
    resend_btn = ttk.Button(row, text="↻ 重发选中")
    resend_btn.pack(side=LEFT)
    open_btn = ttk.Button(row, text="📂 打开位置")
    open_btn.pack(side=LEFT, padx=3)
    clear_history_btn = ttk.Button(row, text="清空历史")
    clear_history_btn.pack(side=RIGHT)
    history_list = ttk.Treeview(history_box,
                                columns=("kind", "dir", "detail"),
                                show="headings", height=5)
    for col, title in (("kind", "类型"), ("dir", "方向"),
                       ("detail", "内容")):
        history_list.heading(col, text=title)
    history_list.pack(fill=BOTH, expand=True)
    ttk.Label(history_box, textvariable=stats_var).pack(anchor="w")

    bottom = ttk.Frame(root, padding=(10, 0, 10, 10))
    bottom.pack(fill=X)
    ttk.Label(bottom, textvariable=status).pack(side=LEFT)

    # ---- 逻辑 ----
    def refresh_devices():
        devices = sorted(discovery.list_devices(),
                         key=lambda d: (not settings.is_favorite(
                             d.fingerprint), d.name))
        state["devices"] = devices
        device_list.delete(*device_list.get_children())
        for d in devices:
            star = "★ " if settings.is_favorite(d.fingerprint) else ""
            device_list.insert("", END, text=f"{star}{d.label} {d.short_code}",
                               values=(f"{d.ip}:{d.port}",
                                       d.fingerprint[:8]))
        recent_list.delete(0, END)
        for r in settings.get("recent") or []:
            recent_list.insert(END, f"{r.get('name') or r['ip']} "
                                    f"{r['ip']}:{r['port']}")
        root.after(3000, refresh_devices)

    def refresh_history():
        keyword = search_entry.get().strip()
        items = history.search(keyword)[:30] if keyword \
            else history.load()[:30]
        state["history_items"] = items
        history_list.delete(*history_list.get_children())
        for item in items:
            lock = "🔒" if item.get("encrypted") else ""
            history_list.insert("", END, values=(
                item.get("kind", ""), item.get("direction", "") + lock,
                f"{file_icon(item.get('detail', ''))} "
                f"{item.get('detail', '')}"))
        st = history.stats()
        top = "、".join(f"{t['peer']}×{t['count']}"
                        for t in st["top_peers"][:3])
        stats_var.set(f"📊 共 {st['count']} 条 · {human_size(st['bytes'])}"
                      + (f" · 常联系 {top}" if top else ""))

    def refresh_basket():
        basket_list.delete(0, END)
        total = 0
        for path in state["basket"]:
            if path.is_file():
                size = path.stat().st_size
            elif path.is_dir():
                size = sum(f.stat().st_size for f in path.rglob("*")
                           if f.is_file())
            else:
                size = 0
            total += size
            kind = "📁 文件夹" if path.is_dir() else file_icon(path.name)
            basket_list.insert(
                END, f"{kind} {path.name}（{human_size(size)}）")
        basket_var.set(f"篮子 {len(state['basket'])} 项，"
                       f"共 {human_size(total)}")

    def add_to_basket(paths):
        for path in paths:
            path = Path(path)
            if path.exists() and path not in state["basket"]:
                state["basket"].append(path)
        refresh_basket()
        if paths:
            set_status(f"已加入篮子 {len(paths)} 项，选设备点发送")

    def refresh_queue():
        queue_list.delete(0, END)
        icons = {"等待": "⏳", "发送中": "📤", "完成": "✅",
                 "失败": "❌", "已取消": "⏹"}
        for item in queue.items[-8:]:
            pct = item.done * 100 // item.total if item.total else 0
            queue_list.insert(
                END, f"{icons.get(item.status, '')} {item.name} "
                     f"{item.status} {pct}% {item.message[:30]}")
        done_n, total_n, done_b, total_b = queue.overall
        if total_n:
            progress_var.set(
                f"队列 {done_n}/{total_n} · {human_size(done_b)} / "
                f"{human_size(total_b)}"
                + ("（已暂停）" if queue.pause_event.is_set() else ""))
            if total_b:
                progress_bar.config(value=done_b * 100 // total_b)
            if queue.current:
                state["meter"].update(done_b)
                draw_curve()

    def target():
        sel = device_list.selection()
        if sel:
            d = state["devices"][device_list.index(sel[0])]
            settings.remember_recent(d.ip, d.port, d.name, d.fingerprint)
            return d.ip, d.port, d.fingerprint
        ip = ip_entry.get().strip()
        if ip:
            settings.remember_recent(ip, TRANSFER_PORT)
            return ip, TRANSFER_PORT, ""
        messagebox.showinfo("先选设备", "先在左边选一台设备，或手动填 IP。")
        return None

    def apply_options():
        try:
            kbps = max(float(rate_var.get() or 0), 0)
        except ValueError:
            kbps = 0
            rate_var.set("0")
        queue.rate_limit_bps = kbps * 1024
        queue.folder_mode = "sync" if sync_var.get() else "zip"
        settings.set("rate_limit_kbps", kbps)
        settings.set("folder_sync", bool(sync_var.get()))
        settings.set("clipboard_sync", bool(clip_sync_var.get()))
        settings.set("notify", bool(notify_var.get()))
        return kbps

    def do_send_basket():
        picked = target()
        if not picked:
            return
        if not state["basket"]:
            messagebox.showinfo("篮子为空", "先把文件加入待发送篮。")
            return
        host, tport, fp = picked
        queue.sender_name = state["name"]
        apply_options()
        queue.add(list(state["basket"]), host, tport, fp)
        state["basket"] = []
        refresh_basket()
        state["meter"] = SpeedMeter()
        queue.resume()
        queue.start()
        set_status(f"队列发送到 {host}，失败不会卡住后面的")

    def do_send_favs():
        if not state["basket"]:
            messagebox.showinfo("篮子为空", "先把文件加入待发送篮。")
            return
        favs = [d for d in state["devices"]
                if settings.is_favorite(d.fingerprint)]
        if not favs:
            messagebox.showinfo("无在线收藏", "没有在线的收藏设备"
                                              "（先⭐收藏并等它出现）。")
            return
        apply_options()
        for d in favs:
            queue.add(list(state["basket"]), d.ip, d.port, d.fingerprint)
        state["basket"] = []
        refresh_basket()
        queue.resume()
        queue.start()
        set_status(f"队列发送到 {len(favs)} 台收藏设备，逐台发")

    def peek_target():
        sel = device_list.selection()
        if sel:
            d = state["devices"][device_list.index(sel[0])]
            return d.ip, d.port, d.fingerprint
        ip = ip_entry.get().strip()
        return (ip, TRANSFER_PORT, "") if ip else None

    def clipboard_poll():
        if clip_sync_var.get():
            try:
                text = root.clipboard_get()
            except Exception:  # noqa: BLE001
                text = ""
            picked = peek_target()
            if picked and clip_state.should_send(text):
                host, tport, fp = picked
                threading.Thread(
                    target=lambda: send_text(
                        host, tport, text, sender_name=state["name"],
                        history=history, identity=identity,
                        expected_fingerprint=fp), daemon=True).start()
                set_status("📋 剪贴板已同步到选中设备")
        root.after(1500, clipboard_poll)

    def do_send_text(text=None):
        picked = target()
        text = (text if text is not None else text_entry.get()).strip()
        if not picked:
            return
        if not text:
            messagebox.showinfo("先输入文字", "输入框/剪贴板里没有文字。")
            return
        host, tport, fp = picked

        def work():
            result = send_text(host, tport, text,
                               sender_name=state["name"], history=history,
                               identity=identity, expected_fingerprint=fp)
            set_status(("✅ " if result.ok else "❌ ") + result.message)
            root.after(0, refresh_history)
        threading.Thread(target=work, daemon=True).start()

    def do_clipboard_text():
        try:
            do_send_text(root.clipboard_get())
        except Exception:  # noqa: BLE001
            messagebox.showinfo("剪贴板", "剪贴板里没有文字。")

    def do_clipboard_image():
        path = save_clipboard_image(save_dir)
        if path:
            add_to_basket([path])
            set_status(f"剪贴板图片已存为 {path.name} 并加入篮子")
        else:
            messagebox.showinfo(
                "剪贴板图片",
                "没取到剪贴板图片。先截图/复制图片再试；"
                "macOS 需装 pngpaste，Linux 需 xclip 或 wl-paste。"
                "也可以在手机网页里直接粘贴图片上传。")

    def do_star():
        sel = device_list.selection()
        if not sel:
            messagebox.showinfo("先选设备", "先在左边选一台设备。")
            return
        d = state["devices"][device_list.index(sel[0])]
        if not d.fingerprint:
            messagebox.showinfo("旧版设备", "对方是旧版，没有身份指纹，"
                                            "不能收藏。")
            return
        now = settings.toggle_favorite(d.fingerprint, d.name, d.avatar)
        receiver.trusted_fingerprints = settings.trusted_fingerprints()
        set_status(f"{'已收藏' if now else '已取消收藏'} {d.label}；"
                   "自动接收设为「仅收藏」时它发文件不用确认")

    def do_share():
        files = filedialog.askopenfilenames(title="选择分享给手机的文件")
        for file in files:
            web.share_file(Path(file))
        if files:
            set_status(f"已分享 {len(files)} 个文件，手机扫码即可下载"
                       "（多个可打包下载）")

    def do_change_dir():
        chosen = filedialog.askdirectory(title="选择保存目录")
        if chosen:
            receiver.save_dir = Path(chosen)
            web.save_dir = Path(chosen)
            Path(chosen).mkdir(parents=True, exist_ok=True)
            save_label.config(text=f"保存到：{chosen}")
            settings.set("save_dir", chosen)

    def do_nickname():
        win = Toplevel(root)
        win.title("改昵称")
        ttk.Label(win, text="别人看到的设备名：", padding=8).pack(anchor="w")
        entry = ttk.Entry(win, width=30)
        entry.insert(0, state["name"])
        entry.pack(padx=8)

        def save():
            new = entry.get().strip()[:40]
            if new:
                state["name"] = new
                discovery.name = new
                receiver.name = new
                settings.set("nickname", new)
                title_label.config(
                    text=f"{identity.avatar} {new}（{local_ip()}:{port}）"
                         f"  指纹 {pretty_fingerprint(identity.fingerprint)}")
                set_status(f"昵称已改成 {new}")
            win.destroy()
        ttk.Button(win, text="保存", command=save).pack(pady=8)

    def selected_history():
        sel = history_list.selection()
        if not sel:
            return None
        return state["history_items"][history_list.index(sel[0])]

    def do_resend():
        item = selected_history()
        if not item or not item.get("path") \
                or not Path(item["path"]).exists():
            messagebox.showinfo("不能重发", "这条记录没有可重发的文件"
                                            "（可能已移动/删除）。")
            return
        host = item.get("host") or ""
        if not host:
            picked = target()
            if not picked:
                return
            host, tport, fp = picked
        else:
            tport = int(item.get("port") or TRANSFER_PORT)
            fp = item.get("fingerprint", "")
        queue.add([Path(item["path"])], host, tport, fp)
        queue.start()
        set_status(f"重发 {Path(item['path']).name} → {host}")

    def do_open_history():
        item = selected_history()
        if item and item.get("path"):
            _open_path(Path(item["path"]).parent)
        else:
            _open_path(receiver.save_dir)

    def apply_theme():
        theme = DARK if state["dark"] else LIGHT
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", background=theme["bg"], foreground=theme["fg"])
        style.configure("TButton", padding=6)
        root.configure(bg=theme["bg"])
        for box in (recent_list, basket_list, queue_list):
            box.config(bg=theme["bg"], fg=theme["fg"],
                       selectbackground=theme["accent"])
        curve.config(bg=theme["bg"])
        theme_btn.config(text="☀️ 浅色" if state["dark"] else "🌙 深色")

    def toggle_theme():
        state["dark"] = not state["dark"]
        settings.set("theme", "dark" if state["dark"] else "light")
        apply_theme()

    def on_auto_mode(*_):
        receiver.auto_mode = auto_mode_var.get()
        settings.set("auto_mode", auto_mode_var.get())
        labels = {"never": "每次确认", "favorites": "仅收藏自动接收",
                  "all": "全部自动接收"}
        set_status(f"自动接收：{labels[auto_mode_var.get()]}")

    add_files_btn.config(command=lambda: add_to_basket(
        filedialog.askopenfilenames(title="选择文件加入篮子")))
    add_folder_btn.config(command=lambda: add_to_basket(
        [p] if (p := filedialog.askdirectory(title="选择文件夹")) else []))
    clip_img_btn.config(command=do_clipboard_image)
    remove_btn.config(command=lambda: (
        [state["basket"].pop(i) for i in
         sorted(basket_list.curselection(), reverse=True)],
        refresh_basket()))
    clear_basket_btn.config(command=lambda: (state["basket"].clear(),
                                             refresh_basket()))
    send_btn.config(command=do_send_basket)
    send_favs_btn.config(command=do_send_favs)
    group_btn.config(command=lambda: (
        setattr(discovery, "group", group_var.get().strip()),
        settings.set("group", group_var.get().strip()),
        set_status(f"分组已应用：{group_var.get().strip() or '（全部）'}"
                   "，只显示同组设备")))
    share_text_btn.config(command=lambda: (
        web.share_text(text_entry.get()),
        set_status("文字已分享到手机网页，手机刷新点复制"
                   if text_entry.get().strip()
                   else "先在文字框输入要分享的文字")))
    pause_btn.config(command=lambda: (queue.pause(), refresh_queue()))
    resume_btn.config(command=lambda: (queue.resume(), refresh_queue()))
    cancel_btn.config(command=queue.cancel_current)
    retry_btn.config(command=lambda: set_status(
        f"重试 {queue.retry_failed()} 个失败项"))
    text_btn.config(command=lambda: do_send_text())
    clip_btn.config(command=do_clipboard_text)
    star_btn.config(command=do_star)
    share_btn.config(command=do_share)
    unshare_btn.config(command=lambda: (web.clear_shared(),
                                        set_status("已取消全部分享")))
    dir_btn.config(command=do_change_dir)
    nick_btn.config(command=do_nickname)
    theme_btn.config(command=toggle_theme)
    search_btn.config(command=refresh_history)
    search_entry.bind("<Return>", lambda e: refresh_history())
    resend_btn.config(command=do_resend)
    open_btn.config(command=do_open_history)
    clear_history_btn.config(command=lambda: (history.clear(),
                                              refresh_history(),
                                              set_status("历史已清空")))
    history_list.bind("<Double-1>", lambda e: do_resend())
    auto_mode_var.trace_add("write", on_auto_mode)

    def on_recent_double(_event):
        sel = recent_list.curselection()
        recent = settings.get("recent") or []
        if sel and sel[0] < len(recent):
            ip_entry.delete(0, END)
            ip_entry.insert(0, recent[sel[0]]["ip"])
    recent_list.bind("<Double-1>", on_recent_double)

    if DND_FILES is not None:
        try:
            basket_list.drop_target_register(DND_FILES)
            basket_list.dnd_bind(
                "<<Drop>>",
                lambda e: add_to_basket(parse_drop_paths(e.data)))
        except Exception:  # noqa: BLE001 - 拖拽不可用不挡主功能
            pass

    apply_theme()
    set_status("就绪：把文件加入篮子，选设备加密发送；或手机扫码")
    refresh_devices()
    refresh_history()
    refresh_basket()
    clipboard_poll()
    root.after(5000, lambda: (refresh_history(),
                              root.after(5000, refresh_history)))

    def on_close():
        if queue.running and not messagebox.askyesno(
                "传输中", "还有文件在传输，确定关闭吗？"
                          "（已传部分可断点/增量续传）"):
            return
        discovery.stop()
        receiver.stop()
        web.stop()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()
    return 0
