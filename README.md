# IPFinal 节点纯净度

在 Loon 节点菜单手动运行，一次检查一个出口。支持 IPv4、IPv6、深浅色和分享模式。在 Mac 的原生弹窗中使用紧凑排版。无需 API 密钥、重写或 MITM。

## 通过 URL 安装

使用支持新版通用脚本和插件参数的 Loon（Build 983 或更新版本）。在「插件」中点「＋」，粘贴下方链接并保存。更新时在插件详情内点「更新插件」。

```text
https://raw.githubusercontent.com/Dylan-Acc/Loon/main/IPFinal.plugin
```

连接 Loon，在「节点」或「策略」里打开目标节点的菜单（Mac 右键，iOS 长按），选择「IPFinal 节点纯净度」。若选择策略组，各站可能命中组内不同节点。要比较单一出口，建议直接选具体节点。

- **多站交叉验证** 默认开启，同时检测 Google 搜索位置。关闭后只访问 IPFinal。
- **分享模式** 默认关闭。开启后隐藏节点名、部分 IP 和指向完整 IP 的链接。Google 页脚地名、地区、组织和 ASN 仍然可见。
- **本地使用** 可将同目录的 `IPFinal.js` 放入 Loon 本地脚本目录，并使用 `IPFinal.local.plugin`。也可在配置的 `[Script]` 下直接添加以下规则。两种方式任选其一，直接添加规则时使用默认选项。

```ini
generic then script("IPFinal.js") with tag="IPFinal 节点纯净度", img_url="checkmark.shield.fill.system", timeout=22, enable=true
```

## Google 搜索位置与送中检测

通过目标节点进行一次固定词为 `Google` 的[搜索](https://www.google.com/search?q=Google&hl=zh-CN&pws=0&ie=UTF-8&oe=UTF-8)，不带账号 Cookie，不指定国家。只读取搜索页脚里[明确标注依据 IP 地址推断](https://support.google.com/websearch/answer/179386?hl=zh-Hans)的地区和地名。Google 不回显出口 IP，因此单独展示，不计入六站核对或纯净度评分。

| 标签 | 含义 |
| --- | --- |
| 未见送中 | 页脚标注的地区在中国大陆以外。若与出口地区不同，会额外提示。 |
| 疑似送中 | 出口地区在中国大陆以外，Google 页脚显示中国大陆。 |
| 大陆出口 | 出口地区和 Google 页脚均为中国大陆。 |
| 无法判断 | 无法读取带 IP 来源的页脚、出口不一致或缺少可靠的地区信息。 |

Google 有时要求浏览器执行 JavaScript、确认同意或完成验证。此时点报告里的「手动核对」，确认浏览器也走被测节点，再滚动到页底查看地名和位置来源。如果来源是设备定位或历史活动，请勿用于判断。插件不会根据页面语言、跳转域名或其他 Google 服务猜测结果。

## 评分与网络归属

| 来源 | 用途 |
| --- | --- |
| [IPFinal 信息卡](https://ipfinal.com/card/) | 原始纯净度、原生或广播标签、网络类型、位置与 ASN。90 分起显示「极度纯净」。 |
| [Ping0 免费接口](https://ping0.cc/ip/api) | 复核出口、中文位置和 ASN。未使用付费风控查询。 |
| [ipx.al](https://ipx.al/api) | 注册地、使用地、网络判定、风险标记、健康分和整个 ASN 的人机流量比例。日期来自 Radar 数据。 |
| [IPQuery](https://ipquery.io/developers/api) | 风险分越低越好，另列 VPN、代理、Tor、机房等标记。 |
| [ipwho.is](https://ipwhois.io/documentation) | 运营商、域名及地区复核。 |
| [ipapi.is](https://ipapi.is/free-tier.html) | 企业归属及 ASN 复核。 |

优先展示 IPFinal 所见的出口。其他 IP 单列，不参与该出口的评分和资料汇总。IPFinal 不可用时，展示响应站点最多的出口，纯净度留空。网站可能共享数据源，站点数量只表示多少个响应看到了同一 IP。注册地、使用地、网络类型或 ASN 可能因数据库更新周期不同而出现差异。

IPFinal 公开卡片未提供评分置信度和精确用途。报告保留网络类型标签，可在未开启分享模式时从底部打开 [IPFinal](https://ipfinal.com/) 查看更多信息。人机比例反映 ASN 的整体流量。不同机构的分数分别展示，不做平均。评分不能保证特定服务可用。

## 数据与维护

每次运行通过指定节点向所选站点发送 HTTPS 自查请求。Ping0 连接失败时可按 IPFinal 返回的地址族补试一次，遇到限流时不重试。站点会看到相应的出口 IP。脚本不会主动上传节点名、订阅链接或配置，不保存历史记录，也不会自动切换策略。单站超时、限流、卡片改版或缺失字段都会影响可见内容。请遵守 [IPFinal 服务条款](https://ipfinal.com/terms/)，避免批量或频繁查询。

离线自测使用 Node.js 20 或更高版本，在仓库根目录执行 `node --test tests/plugin.test.mjs`。测试使用文档示例地址。可运行 `PREVIEW=preview.html node --test tests/plugin.test.mjs` 生成静态示例。
