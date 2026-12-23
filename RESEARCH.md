# 同类调研（2026-12-22，v1.3.0 加强前）

原则：只学优点，不学广告/会员/捆绑/账号墙。来源为本次网络+GitHub 搜索结果。

## 逐家优点与本版落地

| 同类 | 值得学的优点 | 来源 | v1.3 落地 |
|---|---|---|---|
| LocalSend | 自动发现、收藏+Quick Save 三档、加密、链接/二维码分享、文字一键复制/打开链接、文件夹保留结构、昵称 | https://www.funkyspacemonkey.com/localsend-share-files-without-cloud ；https://www.neatnettricks.com/localsend-review/ | 已有收藏/加密/二维码；本版补文件夹保留结构（增量同步）、收到链接可打开 |
| PairDrop / Snapdrop | 浏览器零安装、配对码/二维码、粘贴发送、多文件总进度、传输中防休眠/关窗警告、改显示名 | https://github.com/schlagmichdoch/PairDrop ；https://www.ithub.directory/file-sharing-sync/pairdrop | 已有网页/粘贴/二维码；本版补传输中关窗警告、电脑文字分享到手机网页 |
| KDE Connect | 共享剪贴板（复制即同步）、通知同步、文件/URL 分享、TLS | https://play.google.com/store/apps/details?id=org.kde.kdeconnect_tp ；https://en.wikipedia.org/wiki/KDE_Connect | 本版补可选剪贴板同步（防回环）、传输完成桌面通知 |
| Quick Share | 附近设备点选、多接收者排队/同时发、传输通知可取消、同账号自动接受、二维码 | https://support.google.com/files/answer/15685428 | 本版补一键发篮子到全部在线收藏设备（队列逐台发） |
| Send Anywhere | 一次性 6 位码（10 分钟过期）、链接多人群发、二维码、Wi-Fi Direct、历史 | https://play.google.com/store/apps/details?id=com.estmob.android.sendanywhere&hl=en_US&gl=JP ；https://sendanywhere.app/ | 本版补手机分享链接过期（TTL）；不做云链接/账号 |
| 茄子快传 / 快牙 | 热点直连免流量、批量、断点续传、分类管理、群组分享、记录查看 | https://www.tyg888.com/wangyou/22013.html ；https://www.tvmao.com/hmsoft/330669.html ；https://www.cbrcw.com/azsoft/7006.html | 已有批量/续传/历史；群组分享→多设备发送。注：部分中文下载站文案夸大，仅取功能点 |
| Warpinator | 自动发现、整文件夹接收、多传输并行、群组码限谁能连、手动连接、加密、压缩 | https://play.google.com/store/apps/details?id=slowscript.warpinator&hl=en&gl=fr ；https://www.linuxlinks.com/warpinator-share-files-across-lan/ | 本版补设备分组（群组码过滤发现列表）、文件夹结构保留 |
| NitroShare | 拖拽、队列状态区分等待/进行、断传续传、结果反馈 | https://gitnux.org/best/lan-file-transfer-software/ | 已有队列；本版补限速与定时发送调度 |
| LANDrop | 同 Wi-Fi 自动发现、不压缩原图、信任设备免确认、热点可用、按 IP 发送 | https://usefwd.io/blog/landrop-alternatives/ | 已有信任/手动 IP；保持原文件不压缩 |
| croc | 码短语 PAKE 端到端加密、多文件/文件夹、断点续传、二维码、排除规则 | https://github.com/schollz/croc | 已有加密/续传；本版同步支持忽略规则（.puppyignore/glob） |
| Magic Wormhole | 短码一次一用、SPAKE2、无账号无公网 IP、文字/目录 | https://srift.app/resources/comparisons/cli-file-transfer-tools-compared ；https://cortex.aurixco.de/knowledge/transport-tools/ | 借鉴短码思想已有 PIN；不做公网中继（局域网定位） |
| Syncthing / Resilio | 文件夹增量/分块同步、只传变化、冲突不覆盖、忽略规则、限速、状态统计 | https://foldpair.com/compare/best-encrypted-folder-sync-tools-without-cloud-storage/ ；https://faun.dev/toolbox/resilio-sync-vs-syncthing/ | 本版核心：文件夹增量同步（清单比对 SHA-256、只传变化、保留结构）、限速、历史统计 |

## 对照短板（本版前）

- 文件夹只能打包 zip，对方要解压，且每次全量重传 → 本版增量同步解决。
- 无限速，大文件占满 Wi-Fi → 本版令牌桶限速（发送端）。
- 剪贴板只能手动发一次 → 本版可选自动同步。
- 同网段设备多时列表杂 → 本版群组码过滤。
- 手机下载中断要从头 → 本版 HTTP Range 断点下载；分享链接不过期 → TTL。
- 历史只有列表无统计 → 本版统计（次数/字节/方向/常联系设备）。
- 完成无系统通知 → 本版桌面通知（尽力而为）。

## 明确不做

广告、会员、捆绑、账号体系、云中转存储、资讯推送。公网穿透/中继（croc/Wormhole 式）与局域网定位冲突，暂不做并在 README 写明。

## 2026-12-22 晚轮追加
搜：LocalSend（1.19.0 2026-11-23、1.19.2：防火墙入站/出站可达性、HTTPS 徽标、接受/拒绝快捷键、hashtag code 回归、限同时入站防资源耗尽、CLI 过滤远程文本有害字符、校验和改可选、收藏指纹校验、JSON 体大小限）、PairDrop 1.11.3（免装网页、配对码、断线重连仍开放需求）、Snapdrop、KDE Connect（剪贴板/通知/遥控）、Quick Share（系统分享菜单）、Warpinator（群组码）、Send Anywhere（链接过期）。抽优点落地：#短码、diagnose 诊断、入站限流、远程文本过滤。未学：公网中继（坚持不经服务器）、校验和可选关（我们保留 SHA-256 必验）。
来源：linuxconsultant.org / forgepc.co.uk / linuxmind.dev 的 LocalSend 1.19 报道、getgreyspace.com 对比（2026-12-04/10 核官方仓）、relic.space、trendswheel.com。
