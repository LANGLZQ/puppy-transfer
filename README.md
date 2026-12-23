# 🐶 小狗传文件 puppy-transfer

局域网文件/文字互传，手机浏览器也能传。**无广告、无捆绑、无弹窗**，不经过任何服务器，文件只在你的局域网里走。

学了同类软件的优点集合制作（逐家调研见 RESEARCH.md）：LocalSend、PairDrop/Snapdrop、茄子快传/快牙、Send Anywhere、KDE Connect、Quick Share、Warpinator、NitroShare、LANDrop、croc、Magic Wormhole、Syncthing/Resilio。

## 功能

- **自动发现设备**：同一 Wi-Fi 下运行本软件的设备自动出现在列表（UDP 广播）；广播被路由器拦时可子网扫描兜底（`discover --scan`），也可手动填 IP。
- **加密发送文件/文件夹**：设备间默认加密传输（见安全一节）；大文件流式传输，进度条+速度+剩余时间，可取消；SHA-256 校验；断线自动重试并断点续传；同名不覆盖（自动加序号）。
- **待发送篮 + 传输队列**：先把文件/文件夹/剪贴板图片攒进篮子再选设备发送；队列逐个发、单个失败不卡后面，可暂停/继续/取消/重试失败，看总进度。装了 `tkinterdnd2` 还能直接把文件拖进篮子。
- **接收需确认**：默认弹窗确认才接收（含本批全部接受）；⭐收藏信任设备后，自动接收可设为「仅收藏」免确认，也可全部自动接收。
- **手机浏览器互传**：电脑显示二维码，手机扫码打开网页（自动填 PIN）即可拖拽/粘贴上传、下载电脑分享的文件、发送文字，不装 App；也可手输地址+PIN。
- **文字/剪贴板互传**：发送文字或一键发送剪贴板文字，收到可一键复制。
- **设备昵称与头像**：可改昵称，每台设备有头像和身份指纹，设置自动保存。
- **传输历史**：本地记录收发历史，可搜索、双击重发、打开位置、清空。
- **手机分享打包下载**：分享多个文件给手机时可一键全部打包 zip 下载。
- **文件夹增量同步**（学 Syncthing/LocalSend）：保留目录结构、清单比对 SHA-256 只传变化文件、`.puppyignore` 忽略规则、中断重跑自动跳过已传好的；不删除对方多余文件。GUI 默认开启，可关掉改回 zip 打包。
- **限速与定时发送**（学 Syncthing 带宽限制）：发送限速 KB/s 不占满 Wi-Fi；CLI `--delay` 延迟开始。
- **剪贴板同步**（学 KDE Connect）：可选开启，复制文字自动同步到选中设备、收到自动进剪贴板，防回环；收到链接可一键打开。
- **设备分组**（学 Warpinator 群组码）：设群组码后只显示同组设备；**一键发全部在线收藏设备**（学 Quick Share 多接收者，队列逐台发）。
- **历史统计 + 完成通知**：次数/总字节/常联系设备；收到文件弹桌面通知（可关）；传输中关窗会警告（学 PairDrop）。
- **手机网页增强**：下载支持断点续传（HTTP Range）、分享可设过期（学 Send Anywhere）、电脑文字可分享到手机网页点复制。
- **界面**：深/浅色切换（含列表/曲线一致），状态醒目，常用操作一步到位。

## 安全

- 只在局域网内传输，不经过外部服务器，不需要账号。
- **设备间传输加密**：X25519 临时密钥（前向保密）+ SHAKE-256 流加密 + HMAC 防篡改，纯标准库实现；同一 Wi-Fi 抓包只能看到密文。每台设备有身份指纹，接收确认会显示，核对一致可防中间人；对方是 v1.0 旧版时自动明文兼容并明确标注。
- 接收默认需确认；手机网页带 PIN（可关闭），扫码链接含 PIN，请勿把二维码发给外人。手机网页本身是 HTTP（浏览器自签证书会报警），请在可信 Wi-Fi 使用。
- 文件名清理、防路径穿越；保存目录可选（默认 `~/Downloads/小狗传文件`）。

## 用法

图形界面（双击打包成品，或）：

```bash
python puppy_transfer.py
```

命令行：

```bash
python puppy_transfer.py discover          # 发现设备
python puppy_transfer.py discover --scan   # 广播找不到时子网扫描
python puppy_transfer.py serve             # 接收模式 + 手机网页
python puppy_transfer.py send 192.168.1.5 文件.zip 文件夹/
python puppy_transfer.py text 192.168.1.5 "你好"
python puppy_transfer.py history --search 照片   # 历史搜索
python puppy_transfer.py favorites               # 收藏的信任设备
python puppy_transfer.py serve --auto-mode favorites  # 仅收藏自动接收
python puppy_transfer.py send 192.168.1.5 文件夹/ --sync --limit-kbps 2048
python puppy_transfer.py send 192.168.1.5 大文件 --delay 600   # 10 分钟后发
python puppy_transfer.py history --stats          # 历史统计
python puppy_transfer.py serve --group 家里 --share-text "会议室密码" --share-ttl-min 30
python puppy_transfer.py diagnose          # 找不到设备先诊断防火墙/端口
python puppy_transfer.py send '#1234' 文件.zip   # 用 #短码/设备名发送，不必记 IP
python puppy_transfer.py version
```

端口：发现 UDP 53318、传输 TCP 53319、手机网页 53320。找不到设备时检查：同一 Wi-Fi、防火墙放行、路由器 AP 隔离关闭。

## 打包

```bash
pip install pyinstaller
python build.py   # 产出 dist/puppy-transfer(.exe)
```

也可以用 GitHub Actions 云端打包（`.github/workflows/build.yml`，Windows/macOS/Linux 三平台）。

## 短板（诚实说明）

- 手机网页是 HTTP+PIN（设备间传输已加密）；公共 Wi-Fi 下手机传敏感文件仍需谨慎。
- 无 Android/iOS 原生 App（手机走浏览器）；安卓版已排入后续计划。
- 文件夹默认增量同步（保留结构）；关掉同步时打包 zip。同步是单向推送，不删对方多余文件，也不是双向实时同步（那是 Syncthing 的活）。
- 无公网中继：不在同一局域网传不了（croc/Magic Wormhole 靠中继服务器，本软件坚持不经服务器）。
- 剪贴板同步只同步文字（图片走篮子/手机粘贴）；桌面通知在部分系统可能不弹（尽力而为）。
- 桌面拖拽需可选依赖 tkinterdnd2（没装时用篮子的＋文件按钮）；剪贴板图片在 macOS 需 pngpaste、Linux 需 xclip/wl-paste。
