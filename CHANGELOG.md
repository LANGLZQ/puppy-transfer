# 更新日志

## v1.4.0（2026-12-22）
调研 LocalSend 1.19/1.19.2、PairDrop 1.11.3、KDE Connect、Quick Share、Snapdrop、Warpinator（见 RESEARCH.md 晚轮追加）后落地：
- **#短码定位**（学 LocalSend hashtag code）：设备列表/discover 显示稳定 `#NNNN`，`send #1234 文件`、`text 书房电脑 你好` 可用短码/设备名，不必记 IP；多义明确报错
- **网络/防火墙诊断**（学 LocalSend 1.19 可达性诊断）：`diagnose` 查本机 IP、发现/传输/网页三端口可否监听、广播可否发出，给人话修复建议
- **入站限流**（学 LocalSend 1.19 限同时入站）：每 IP 并发≤4、60 秒新建≤30，超限明确回绝防资源耗尽
- **远程文本过滤**（学 LocalSend 1.19 CLI 过滤有害字符）：收到的文字/发送者名剥 ANSI 转义、控制与双向字符，防终端注入/视觉欺骗
- 测试 42→46 全过；自我使用 diagnose/version 真跑（本环境广播发不出已如实提示）。无广告无会员无捆绑。

## v1.3.0（2026-12-22）
宽搜同类（LocalSend/PairDrop/Snapdrop/KDE Connect/Quick Share/
Send Anywhere/茄子快传/快牙/Warpinator/NitroShare/LANDrop/croc/
Magic Wormhole/Syncthing/Resilio，逐家优点与来源见 RESEARCH.md）
后加强，无广告/会员/捆绑：
- **文件夹增量同步**（Syncthing/LocalSend）：清单 SHA-256 比对、
  只传变化、保留结构、.puppyignore 忽略、中断重跑跳过已传、
  不删对方文件；GUI 默认开，CLI send --sync
- **限速/定时发送**（Syncthing 带宽限制）：令牌桶限速 KB/s，
  CLI --limit-kbps/--delay，队列调度
- **剪贴板同步**（KDE Connect）：可选自动同步文字到选中设备、
  收到进剪贴板、防回环；收到链接一键打开（LocalSend）
- **设备分组**（Warpinator 群组码）+ **发全部在线收藏设备**
  （Quick Share 多接收者）
- **历史统计**（次数/字节/常联系）+ **完成桌面通知** +
  传输中关窗警告（PairDrop）
- **手机网页**：Range 断点下载、分享过期 TTL（Send Anywhere）、
  电脑文字分享到网页点复制
- UI：选项分组、深色列表/曲线一致、篮子文件夹真实大小、窗口加大
- 42 个测试（新增 9）；自我使用：双实例 CLI 限速同步 2MB 逐字节
  一致、二次同步全跳过、curl Range 206/文字/上传、历史统计、
  加密文字回归、Xvfb GUI 构造验证；UDP 发现/剪贴板同步/桌面
  通知/拖拽未真机验证

## v1.2.0（2026-12-22）
再次宽搜同类（Warpinator/NitroShare/LANDrop/Feem/Dukto、LocalSend
收藏与快速保存、Link Mesh/HM互传队列与暂停、PairDrop 粘贴图片、
GitHub Warpinator 1.6k★/LANDrop 6k★、tkinterdnd2 拖拽方案）后加强：
- **待发送篮 + 传输队列**（学 Warpinator/NitroShare/Link Mesh）：先攒
  文件/文件夹/剪贴板图片再选设备，队列逐个发、单个失败不卡后面，
  暂停/继续/取消当前/重试失败，总进度队列 x/y；CLI send 同样走队列
- **收藏设备 + 自动接收三档**（学 LocalSend/Warpinator/LANDrop）：
  ⭐收藏信任设备（按身份指纹），自动接收可选每次确认/仅收藏/全部，
  仅加密验证过的收藏设备免确认；收藏排前面，最近设备双击填入
- **本批全部接受**（学 Link Mesh）：确认弹窗可一键放行同设备 2 分钟
- **历史搜索/重发/打开位置/清空**（学 Send Anywhere/LocalSend）；
  CLI 新增 history、favorites 命令，serve --auto-mode
- **剪贴板图片**（学 PairDrop 粘贴）：一键把截图加入篮子发送；
  接收确认显示图片格式尺寸，收到 PNG/GIF 弹预览；装了 tkinterdnd2
  时可把文件直接拖进篮子（可选依赖，没装有明确提示）
- **手机网页打包下载**：分享多个文件可一键全部打包 zip 下载，
  可取消全部分享；速度曲线图
- 33 个测试（新增 9）；自我使用：CLI 队列批量 4 文件逐字节一致、
  历史搜索、curl 打包下载解压核对、Xvfb GUI 构造验证；
  拖拽/剪贴板图片/UDP 发现未真机验证（本机无 tkinterdnd2、UDP 受限）

## v1.1.0（2026-12-22）
宽搜同类（掘金/GreySpace 评测榜单、LocalSend/PairDrop/KDE Connect/茄子快传/
快牙/Send Anywhere 功能页、GitHub 榜单 LocalSend 105k★/croc 41k★/
Magic Wormhole 23k★/PairDrop 12k★）后对照差距加强：
- **加密传输**（学 LocalSend TLS）：X25519 临时密钥前向保密 + SHAKE-256
  流加密 + HMAC 防篡改，纯标准库；设备身份指纹+头像，接收确认显示
  指纹与加密状态；指纹不符断开防中间人；旧版对方自动明文兼容并标注
- **二维码**（学 LocalSend/PairDrop 扫码）：纯标准库 QR 生成（已用 zxing
  解码验证），GUI 显示二维码、CLI 打印终端二维码，扫码打开手机网页
  自动填 PIN
- **设备昵称**（学 LocalSend/PairDrop 改名）：可改昵称，昵称/保存目录/
  主题/自动接收持久化；设备列表显示头像+指纹
- **手机网页**（学 PairDrop 粘贴、Send Anywhere 拖拽）：拖拽上传、粘贴
  截图/图片上传、上传进度条+总进度、深色自适应、分享列表文件图标
- **断线自动重试续传**（学 GreySpace/croc）：发送中断自动重试并断点
  续传，拒绝/取消/指纹不符不重试
- **剪贴板文字**（学 KDE Connect/LocalSend）：一键发送剪贴板文字，
  收到文字可一键复制；进度条+平滑速度+剩余时间
- 24 个测试（新增 11）；自我使用：双实例加密互传 3MB 逐字节一致
  （约 90MB/s 本机回环）、加密文字、curl 模拟手机上传/下载/文字/错 PIN、
  二维码 zxing 解码、Xvfb GUI 构造验证；本机 UDP 被沙箱禁止，
  发现功能未真机验证
## v1.0.0（2026-12-22）
首版。先宽搜同类软件（LocalSend、PairDrop、Snapdrop、茄子快传、快牙、NetSend、HFS、KDE Connect 及 GitHub 热门榜单），集合优点制作：
- 局域网 UDP 广播自动发现设备 + 子网扫描兜底 + 手动 IP
- TCP 文件/文件夹传输：进度/速度/取消、SHA-256 校验、断点续传、同名不覆盖
- 接收默认确认、可自动接收；保存目录可选
- 手机浏览器互传网页（PIN 保护）：上传、下载分享文件、发文字
- 文字互传、传输历史、深/浅色界面
- 安全：文件名清理、防路径穿越、不静默接收
- 13 个单元测试；自我使用：双实例互传 3MB 文件逐字节一致、文字、curl 模拟手机上传/下载/文字、Xvfb GUI 截图验证
