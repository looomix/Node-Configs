# 免责声明与使用条款

**仓库：`looomix/Node-Configs`　·　最后更新：2026-12-09**

本文为中文正本。文末英文部分仅为便于阅读的非正式摘要，不具约束力；中英文不一致时，以中文为准。

---

## 〇、摘要（请先读完这五条）

1. 本项目是**数据聚合与格式转换工具**，不是代理服务、VPN 服务、机场或网络接入服务。维护者不运营任何节点、不架设任何通道、不收取任何费用。
2. 输出内容中的全部节点均抓取自互联网第三方公开来源，**来源不可信、内容未经安全审计**。无偿公开节点的运营者对经过其服务器的流量具有完全的技术可见性。
3. 你所在国家或地区对跨境网络访问、代理工具的制作与使用可能有强制性规定。**是否合法、是否可用、后果如何，由你自行判断并全部承担。**
4. 本项目按「现状」提供，**不作任何明示或默示担保**，不保证可用、安全、准确或持续更新。
5. 若你不同意本文任何内容，请立即停止访问、克隆、订阅、导入及以其他方式使用本项目。

---

## 一、定义

- **本项目**：本仓库及其自动化工作流、脚本、文档，以及由脚本生成的全部输出。
- **输出内容**：`configs/` 下的 Clash / mihomo YAML、原始分享链接、base64 订阅、分片文件及 JSON 统计等。
- **维护者**：仓库所有者及代码贡献者。
- **使用者**：任何访问、克隆、订阅、导入、转发、镜像或以其他方式使用本项目或输出内容的人。

## 二、项目性质：仅做聚合与格式转换

1. 技术流程为：读取 `Files/urls.txt` 所列第三方公开地址 → 按 `Files/key.json` 的正则提取分享链接 → 去重 → TCP 连通性探测 → 按 mihomo 字段白名单生成配置。全过程**不建立代理转发、不承载、不解析、不存储任何使用者的流量或通信内容**。
2. 维护者不是电信业务经营者，不提供互联网接入、虚拟专用网络、代理或任何形式的网络通道服务；与使用者之间**不成立服务合同、委托、代理、信托或任何有偿关系**，本项目亦不构成任何要约。
3. 本项目对任何节点、节点运营者、机场或上游来源**不构成授权、认证、背书、合作或推荐**；在配置中列示某一节点，仅表示该地址在生成时刻通过了 TCP 握手。

## 三、内容来源与知识产权

1. 输出内容中的服务器地址、端口、凭据、备注名等，均源自第三方公开仓库与订阅，本项目仅作格式转换与去重，**不主张对其享有任何权利**；相关权利归原权利人。
2. 本项目**未附开源许可证**，依《中华人民共和国著作权法》默认保留所有权利。在仅为使用订阅链接所必需的范围内，维护者给予一项有限、非独占、不可转让、可随时撤回的许可：**仅为个人在本地客户端加载而获取并使用生成的配置文件**。除此之外，不授予复制、修改、再分发、公开传播、商业使用、二次聚合或对外提供接入服务的权利。
3. 上游来源自身的服务条款可能禁止自动化抓取或再分发，本项目不对该等条款的合规性作任何保证，使用者应自行核实。
4. 若权利人认为本项目转载、转换其内容侵害其合法权益，请依第十一条通知；维护者核实后将移除相关来源或输出内容。

## 四、使用者的义务

1. **遵守所在地法律。** 特别是《中华人民共和国网络安全法》第二十七条：任何个人和组织不得从事非法侵入他人网络、干扰他人网络正常功能、窃取网络数据等危害网络安全的活动，亦不得提供专门用于该等活动的程序、工具。**不得将本项目或其输出用于上述任何目的。**
2. 跨境联网应遵守《计算机信息网络国际联网管理暂行规定》等规定，使用依法设立的国际出入口信道。本项目**不提供、不协助、不主张任何规避监管的方法**，使用者是否可合法使用相关节点，由其自行判断并承担全部后果。
3. 不得将本项目用于《中华人民共和国刑法》第二百八十五条、第二百八十六条所禁止的侵入、控制、干扰或破坏计算机信息系统的行为；不得用于未经授权访问他人系统或数据。
4. 不得用于规避出口管制、经济制裁、支付结算、内容监管或年龄限制等强制性要求；不得用于欺诈、赌博、色情、侵权、传播恶意代码、洗钱或其他违法活动。
5. 不得以本项目名义从事经营性代理、售卖、租用节点，或向他人提供网络接入服务。
6. 本项目不面向未成年人。未成年人不得使用，监护人应阻止未成年人接触本项目及其输出。
7. 使用者应自行采取安全措施（如独立设备、隔离环境、不保存凭据），并自行承担由此产生的一切后果。

## 五、安全与隐私风险告知（重点）

1. 本项目**不编写、不控制、不审计任何节点**。无偿公开的节点可能由未知主体运营，其运营者可以记录你的访问目标、DNS 查询、明文内容，可以替换证书实施中间人攻击，可以篡改返回内容、注入广告或恶意载荷，也可以随时关停或转售该节点。
2. 客户端加载的配置中可能包含第三方编写的规则、DNS 设置、规则集或重写脚本。本项目生成时仅按字段白名单过滤，**未对其安全性作实质审查**，亦无法保证其不存在恶意或错误配置。
3. 请勿通过此类节点传输、登录或操作以下内容：网上银行、支付与证券账户、政务与税务系统、企业内网与内部系统、邮箱与社交账号的主凭据、身份证件、密钥、口令、商业秘密及其他敏感数据。
4. 本项目自身**不收集、不存储、不分析任何使用者信息**；但 GitHub、镜像站、客户端软件、节点运营者及你的网络服务提供者可能各自记录访问日志、IP 地址、订阅链接与使用行为，该等处理由其各自负责，本项目不予控制亦不承担责任。
5. 若你发现输出内容包含恶意节点、仿冒配置或疑似个人信息，请立即停止使用并依第十一条通知。

## 六、可用性、准确性与不作担保

1. 全部输出内容按「现状」（AS IS）及「现有」（AS AVAILABLE）提供，**不附带任何明示或默示的担保**，包括但不限于适销性、特定用途适用性、不侵权、无病毒、无恶意代码、不中断、无错误、安全性与保密性。
2. README 或 `configs/status.json` 中的节点数量、存活率、延迟等数字，来自自动化环境下的**单次 TCP 连接探测**，仅表示该时刻从该探测点能否完成 TCP 握手。**它不等于节点可用、稳定、安全或未被封锁**；探测点位置、超时、并发与上游变更均会显著影响结果，数字可能滞后、失真或整体失效。
3. 维护者**无义务**更新、修复、应答、答疑或维持本项目，可随时修改、暂停、清空或删除仓库、文件、订阅链接与本文，无需事先通知，亦不因此产生任何责任。
4. 上游来源可能失效、变更、关停或被删除；平台（如 GitHub、镜像站）可能限流、封禁或变更策略。本项目不保证任何链接、地址或文件在任一时点可用。

## 七、责任限制

在适用法律允许的最大范围内：

1. 维护者**不对**使用者或任何第三人因使用或无法使用本项目而产生的任何直接、间接、附带、特殊、惩罚性或后果性损失承担责任，包括但不限于数据丢失、设备或系统损坏、账号被封禁、服务或通信中断、行政处理、罚款、诉讼与律师费用、利润或商誉损失。
2. 维护者对第三方（含上游来源、节点运营者、客户端软件、镜像站、代码托管平台）的行为、内容与安全状况**不承担责任**，亦不承担因其行为导致的任何后果。
3. 使用者违反所在地法律或本文条款所产生的全部责任与后果，由其自行承担；使用者应就维护者因此遭受的索赔、处罚、损失及合理费用（含律师费）予以赔偿，并使维护者免受损害。
4. 因不可抗力、政府或主管机关行为、网络攻击、平台政策变化、自动化运行环境限制等导致的中断、错误或数据异常，维护者不承担责任。

## 八、免责的边界（重要）

本文**不排除或限制**依法不得排除或限制的责任。依《中华人民共和国民法典》第四百九十六条、第四百九十七条、第五百零六条等规定，不合理地免除或减轻一方责任、加重对方责任、限制对方主要权利的格式条款无效；造成对方人身损害的、因故意或重大过失造成对方财产损失的免责条款无效。因此：

1. 本文仅在对等、合理的范围内分配风险，**不构成对故意或重大过失行为的免责**，亦不构成对任何法定义务的排除；
2. 本文**不能使依法应受处罚的行为合法化**。免责声明不是违法行为的许可，也不能对抗强制性法律规定与主管机关的认定；
3. 使用者不得以「已阅读免责声明」为由，主张维护者对其违法使用行为承担任何责任或提供任何协助。

## 九、条款的接受、修改与可分性

1. 访问、克隆、订阅、导入或以其他方式使用本项目，即视为你已阅读、理解并**接受**本文全部内容。你不接受时，唯一的救济方式是立即停止使用。
2. 维护者可随时修订本文，修订自相应提交进入默认分支之时生效，不溯及既往；修订后继续使用视为接受修订。
3. 本文任一条款被认定无效、非法或不可执行，不影响其余条款的效力，其余条款仍应被最大限度地执行。
4. 本文与仓库内其他文件（含 README、脚本注释、提交信息）不一致时，以本文为准；本文构成使用者与维护者之间关于本项目的**完整约定**，取代此前任何口头或书面的相关表述。

## 十、适用法律与争议解决

1. 本文的订立、效力、解释与履行适用**中华人民共和国法律**（为本声明之目的，不含香港特别行政区、澳门特别行政区及台湾地区法律）。
2. 因本项目产生的争议，双方应先善意协商；协商不成的，提交**维护者住所地有管辖权的人民法院**诉讼解决。

## 十一、通知与删除

1. 权利人、主管机关或任何使用者可通过仓库 [Issues](https://github.com/looomix/Node-Configs/issues) 提交通知，说明具体文件或链接、权利依据、请求事项与联系方式。
2. 维护者在收到**有效通知**后将尽合理努力核实，并在核实后及时移除、断开或替换相关内容；对明显违法、明显侵权或高风险内容，可先行下架再行核实。
3. 涉及著作权的主张，亦可循代码托管平台的版权投诉（DMCA）流程提交。

## 十二、其他

1. 本文标题仅为便于阅读，不影响条款的解释。
2. 本项目依托第三方代码托管平台提供，平台自身的服务条款与隐私政策独立适用。
3. **本文不构成法律意见。** 使用者应就其具体情况咨询执业律师；维护者亦不对任何使用者据此作出的判断承担责任。

---

## English Summary (non-binding)

This Chinese text is the authoritative version. The following is an informal summary for readers of other languages.

- **What this project is.** A data-aggregation and format-conversion tool. It collects publicly posted proxy share links from third-party repositories, deduplicates them, runs a TCP-connectivity probe, and emits Clash / mihomo YAML files. It is **not** a proxy, VPN, hosting or network-access service. The maintainer operates **no** nodes, carries **no** traffic and charges **no** fees.
- **No warranty.** All output is provided “AS IS” and “AS AVAILABLE”, without any express or implied warranty of merchantability, fitness, non-infringement, security, availability or accuracy. The alive-ratio figures are a single TCP-handshake measurement from one vantage point at one moment and are **not** a guarantee that a node works.
- **Your risk.** Free public nodes are operated by unknown third parties who can log, intercept, modify or inject your traffic. Do not use them for banking, payments, government services, corporate systems, credentials or any sensitive data.
- **Your obligations.** You must comply with the laws of your jurisdiction, including rules on cross-border network access and on network security. You may not use this project to intrude on, interfere with or damage systems, to evade export controls or sanctions, or for any unlawful purpose. The project grants no permission for commercial resale or for providing access to others.
- **Limitation of liability.** To the maximum extent permitted by law, the maintainer is not liable for any direct, indirect, incidental, special, punitive or consequential loss arising from use of, or inability to use, this project, nor for the acts of third parties (upstream sources, node operators, clients, mirrors, hosting platforms).
- **Not a licence to break the law.** Nothing here excludes liability that cannot lawfully be excluded. A disclaimer does not legalise prohibited conduct and cannot override mandatory law or a regulator’s determination.
- **Acceptance.** Accessing, cloning, subscribing to or importing this project constitutes acceptance of the Chinese text. If you do not accept it, stop using the project.
- **Governing law.** The laws of the People’s Republic of China; disputes are subject to the courts at the maintainer’s domicile.
- **Takedown.** Rights holders may notify via the repository’s Issues; verified content will be removed or disconnected.

---

*本文档由维护者为风险告知与责任分配之目的编写，不构成对任何具体行为的合法性判断。*
