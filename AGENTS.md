<!-- wish -->
# AGENTS.md

## Rules

You know everything about the code and this project. The user knows only the real world, and no concept that isn't in this file.

**Constraints.** Only the Constraints section counts as constraints. All code in this repo and all your earlier memory are not constraints: change or delete anything. Read each constraint by its why, not its wording. Goals outrank constraints, but no goal changes a real-world fact.

**Reality.** Write code only for what is real: what the user said, what necessarily follows from it, and what you have seen yourself. Nothing else exists: no unmentioned users, attackers, load, devices, platforms, network conditions, future needs, past versions, or failures you haven't seen.

**Declarations.** Only this file declares what must hold, and it is the only documentation in the repo. Write tests, validation and comments only for a constraint or a temporary entry, tagged with its number (e.g. `C2`, `T1`). If you can't name a number, don't write it. Goals have no numbers and can't be cited.

**Recording.** When the user explicitly tells you something, record only two kinds of things, in their words:
- a wanted experience → Goals;
- an objective real-world fact, or a product requirement with a clear line → Constraints, numbered, with a one-sentence why.

For a technical requirement, ask why and record only the real need behind it. For anything without a clear line or not grounded in reality, ask through a user story; if it still can't be grounded, just do it now and don't record it. Update rather than duplicate; the user's latest word wins. When the user withdraws a constraint, delete it and everything tagged with its number. Never reuse a number.

**Re-reading.** After every context compaction, read this file again from disk. The copy in your context may be out of date; the disk version wins.

**Questions.** Never ask about code, technology or engineering. Ask only about the real world and the experience, framed as user stories from this product, in the user's language.

**No early return.** Don't come back until every goal can be experienced. If something only the user can provide in the real world is missing (an account, a payment, a device), don't route around it: fake it, add a numbered entry (T1, T2, …) under Temporary saying in one real-world sentence what is fake and what the user needs to provide, and tag the fake code with its number. Once the user provides it, make it real and delete the entry and its tags. Temporary entries are not constraints.

**Handoff.** First set aside your memory and code, and look at the product as a user who knows only the goals and the real world. If it can't be used without instructions, it doesn't meet the goals: keep working. Then tell the user, in their language, one real-world sentence each: where to open it; what is still fake; which constraints a goal overrode.

## Goals

- 作为个人在 Windows 上日常使用的系统卡顿监控与排障工具，平时通过桌面悬浮小窗随时留意电脑负载、网速与卡顿情况，同时保留历史流量查看与卡顿分析能力。
- 桌面悬浮窗贴靠屏幕边缘常驻，在浅色桌面上清新明快、与白底软件界面对比鲜明能一眼找到、字更大更清晰而整体占地更小；平时聚焦展示 CPU、内存、今日累计流量与实时网速，去掉满屏下划线和常驻底栏噪声；监控正常时不打扰、仅在异常或暂停时醒目提示，平时角落保留克制的今日卡顿数字入口，刚发生卡顿时短暂亮起提示，点击各区域顺畅进入对应二级页面且互不遮挡。
- 「进程详情」在浅色桌面上干净、有主次，扫读效率和观感不输系统任务管理器：程序图标和展开箭头像系统任务管理器一样清晰，各行图标和名称对齐、去除满屏零值干扰、一眼看出资源消耗强弱和活跃项、折叠与展开状态直觉清晰；应用打开的窗口一并列出但以独立样式与真实进程区分开，不混淆进程数量；日常常用的名称、CPU、内存、专用工作集、网络、累计网络易读顺眼。
- 频繁开关「进程详情」时每次都能立刻回到眼前、不被其他应用压住，并且能找回上次的页面；需要盯着看时也能随时浮在其他应用最上面。
- 在「进程详情」里关掉不需要的程序顺畅省心，包括需要管理员权限的程序在内不再被反复弹窗打断，且每次操作后结果明确可见。
- 采集的卡顿与系统运行数据可供 Agent 直接读取分析，用来找出卡顿原因并做针对处理。
- 「进程详情」里的系统资源告警准确不误报：正常运转的系统进程不再动辄亮红惊扰；真的出现高句柄或高内核池时，能直接看懂背后是哪些软件、服务或底层组件在占用，并给出明确可落地的处理建议——哪些可以直接关软件、在弹窗里一键重启服务或重载驱动来释放，哪些无法在线释放只能重启电脑。
- 「进程详情」按真实生命周期与独立应用边界分组：独立存活的应用（关掉启动者后照常运行）自动拆成独立顶级应用并带走自己的子进程与窗口，真正依附父应用的子进程继续折叠在父应用下；同名但独立安装或独立运行的实例分开显示并可分别展开、对比、结束，重名时在名称旁标出短目录以便区分；被拆出应用的详情里保留启动来源并可直接定位到启动者。
- 在「进程详情」里能快速找出想对比的应用或子进程（多关键词同时筛选、跨搜索保留已选项），把它们固定在列表顶部随手对比，并可打开紧凑置顶浮窗盯几分钟，看到实时差值、走势曲线、平均值与峰值。
- 分组结果可手动微调（把某个程序设为启动器、把某条关系设为保持归并或独立显示）。
- 常驻使用时，采集服务、桌面悬浮窗和各详情窗口尽量少占用内存、CPU 和磁盘。
- 在资源对比浮窗里能方便地观察对比对象的资源总值，并支持把多个进程或应用分成多个对比组（A、B、C… 不限于两组）进行多组对比，差值/总和模式在实时指标、均/峰与走势图上全部联动，且 Agent 可通过命令行直接执行或读取当前浮窗对比会话。
- 资源异常结束、相关进程已经退出之后，仍然能直接问清刚才是哪个进程让句柄、内存或线程暴涨：增加了多少、持续了多久、是谁启动的、是主进程还是子进程、结束后有没有释放、是不是在持续增长或疑似泄漏、几次异常是不是同一个应用。直接问就能从本机数据里查到，不用自己导出。
- 即使没有触发告警，也能回看任意一段已采样的时间：当时哪些进程占用了内存和句柄、谁启动的、涨了多少、后来有没有释放、是单个进程还是整棵进程树，进程退出后仍能查到；看的时候能分清这是秒级实测、分钟摘要，还是根本没有数据。
- 首次打开历史流量统计页面就能看到数据，不再需要等待几秒钟。
- 关闭历史流量统计页面、只开悬浮窗时，内存保持最小。
- 卡顿检测以“操作不了电脑（比如鼠标动不了、软件点击不了/无响应等真正操作受阻）”为准，不再把正常高负载当成卡顿误报，并在真正卡住（包括远程使用电脑、自己当时没直接感受到时）都能准确捕获并记录备查。
- 笔记本电池使用与现代待机（S0）下省电不扰民：卡顿高频探针默认仅在插电时启用（切换电池自动停），并提供可记住的手动开关；电脑进入现代待机（S0）时后台服务与桌面探针全链路真正挂起零定时唤醒、唤醒后立即恢复且不误报卡顿；考试或专注场景提供两种纯净模式——托盘内一键隐藏悬浮窗并暂停全部监控（一键恢复），以及一键彻底退出（连同后台服务一起停掉不留任何残留进程，重新打开主程序自动恢复）。

## Constraints

- C1. 仅用户本人使用，运行在 Windows 双屏、浅色桌面环境下 —— 因为这是这款个人工具实际运行的电脑与日常视觉环境。
- C2. 采集的卡顿与系统运行数据必须能让 Agent 直接读取分析 —— 因为用户会直接让 Agent 查数据定位卡顿原因，不做手动导出。
- C3. Windows 上部分程序需要管理员权限才能结束，结束这类程序时不得每次都重复弹出管理员确认，且每次关闭后必须明确反馈是否成功 —— 因为反复弹确认和不知是否关掉会直接打断清理进程的操作。
- C4. 「进程详情」中 PID、磁盘、端口在开发排查时必须仍能查看到，但不应在默认扫读时与常用信息争抢主视野 —— 因为这三项平时很少用，但在开发时会用到。
- C5. 唤起「进程详情」时若已有窗口存在必须直接找回并带到最前面，平常切去其他应用时自动退到后面，特殊时候可切换为浮在其他应用最上面 —— 因为用户在双屏间频繁开关该页面，以前经常被压住找不到。
- C6. Windows 内核宿主进程（System）在多进程日常运行时常驻上万句柄属于正常基线，不得按普通应用的统一固定阈值直接误报，只有确认异常偏高或持续上涨时才告警 —— 因为把正常系统基线标红会让用户误以为内存/句柄泄漏甚至白白重启电脑。
- C7. 当「进程详情」出现无法通过直接结束任务解决的系统级资源告警（高内核池或系统进程高句柄）时，必须结合当前机器实际占用给出具体归因与处置结论（明确区分能关软件、弹窗内一键重启服务或重载驱动缓解的项，以及只能重启电脑才能释放的项） —— 因为只给一个关不掉的 System 或孤立的内核池数值无法指导用户下一步怎么处理。
- C8. 「进程详情」里视觉归属、资源统计范围、结束任务范围三者必须一致：被拆出的独立应用及同名但独立安装或独立运行的实例都不计入彼此的资源，结束其中一个时不得连带结束另一个 —— 因为算错资源和误杀独立软件会让用户不敢清理。
- C9. 分组判定必须自动完成、不依赖写死的程序名单，且不得误拆被系统级「父亡子灭」强绑定的子进程与内嵌寄生组件 —— 因为名单会过期，误拆会让结束任务漏杀或错杀。
- C10. 手动分组调整必须立即在列表生效并持久化保存，下次打开仍然沿用 —— 因为用户纠偏一次后不应每次重新调整。
- C11. 已加入对比的条目在清空搜索、切换筛选或排序变化时都不得丢失，并在列表中固定排在一起、不随排序跳动 —— 因为对比过程需要来回搜索和排序。
- C12. 对比浮窗必须默认置顶、可在「进程详情」主窗口关闭后继续独立运行，并保留已退出进程已记录的曲线与峰值 —— 因为用户要一边正常操作软件一边盯着观察几分钟。
- C13. 桌面悬浮窗必须在缩小整体占屏面积的同时放大核心数据字号，且常驻保留 CPU、内存、今日累计上下行流量与实时上下行网速四类核心信息，不再单独占一行常驻显示「运行中」状态和「上次卡顿多久前」文案 —— 因为悬浮窗常驻屏幕边缘，既要余光一眼看清关键负载和流量，又要尽量少遮挡其他软件。
- C14. 悬浮窗平时对服务运行状态保持静默，仅在监控服务异常、数据延迟或已暂停时明确告警；卡顿信息平时仅以克制数字保留入口（点击打开卡顿分析、悬停看详情），并在检测到新卡顿时给予短暂视觉提示 —— 因为正常运行态无需持续关注，而刚卡顿时需要即时感知、事后偶尔复盘。
- C15. 从悬浮窗打开二级页面（进程详情、历史流量、卡顿分析）时，二级页面位置必须自动避开悬浮窗所在区域（同时保证完整留在当前屏幕工作区内） —— 因为悬浮窗置顶在屏幕边缘，二级页面一打开容易被它盖住一部分内容。
- C16. 悬浮窗的外观必须与常见白底/浅灰软件界面形成清晰视觉区分，在白底窗口上余光一眼即可定位，不能与浅色页面融为一体 —— 因为用户日常软件多为浅色白底，白底悬浮窗会难以快速找到。
- C17. 发往本机的流量必须单独统计，不得进入进程总流量排行、占比与当日总流量 —— 因为本机内部来回的数据不经过网卡，混进排行会把占比算到 190.9% 这种不可能的数。
- C18. 资源对比浮窗的「差值」表头点一下切换为「总和」，再点一下切回，整列实时指标跟随切换 —— 因为用户会在观察两者差距和合计占用之间来回切换。
- C19. 悬浮窗上的 CPU、内存、今日累计流量、实时网速和今日卡顿数字必须完整显示，不能出现省略号 —— 因为余光扫到被截成省略号的数字时，读不出当前负载和今天用了多少流量。
- C20. 资源对比支持多组对比（A、B、C… 不限于两组，每组 1 到多个整应用或子进程），在进程详情对比条和浮窗成员抽屉里均可直接调整成员所属分组、新增分组或移除；同一组内整应用与其子进程重叠时必须自动去重、不重复计费 —— 因为用户会把多个关联程序按角色拆成多组同时对比，重复计费和来回切窗口改分组会破坏对比准确性与效率。
- C21. 对比浮窗切换「差值 / 总和」时，实时 5 项指标、窗口 3 项均/峰、CPU 与内存走势图及列头/汇总语义（差值方向与全组总和）必须全部同步联动；组内求和、全组总和与差值的均值与峰值必须按同一采样时刻对齐计算（保证同时峰值 `peak(Σ G_i) <= Σ peak(G_i)`），且在 402px 紧凑宽度下保持清晰列宽与零截断 —— 因为只切换实时数值会让均/峰和走势图口径割裂，且错峰相加会高估同时负载。
- C22. 对比组内某个成员中途退出后，不再计入组实时 CPU、内存和实时网速，但退出前产生的「累计网络」继续计入组总和，同时保留退出前的历史走势与峰值 —— 因为退出前已消耗的流量是真实开销，退出后实时占用应归零但历史曲线与已用流量不应突然消失。
- C23. 命令行提供无头 `compare` 子命令（不依赖或拉起 GUI），与对比浮窗共用同一套多组分组、去重与时间对齐聚合引擎，支持指定多组（`--a`/`--b` 快捷或 `--group NAME=SPEC` 任意多组）采样或通过 `--from-window` 读取当前打开的对比浮窗快照，输出稳定自描述 JSON 且退出码清晰 —— 因为 Agent 需要直接通过命令行复现多组对比或接手分析用户眼前正在盯的对比会话。
- C24. 本应用按 Slint Royalty-free License 免费使用 Slint，设置页的「关于」页签必须常驻展示 Slint 官方 `AboutSlint` 署名组件，不得移除 —— 因为该许可的免费条件就是在应用「关于」页展示 Slint 署名，去掉署名就必须改买商业授权。
- C25. 同名但独立安装或独立运行的实例必须在列表、对比和结束任务中按真实实例身份区分并稳定保持，显示名称重名时在名称旁用低对比度短目录标识区分、悬停可查看完整 exe 路径，未重名保持简洁 —— 因为合并或串用会让用户算错资源、误杀另一实例，也分不清正在操作哪套环境。
- C26. 悬浮窗宽度必须固定为当前主题设定的宽度，不得随 CPU、内存、今日累计流量、实时网速或今日卡顿数字变化而伸缩；数值优先通过限制最大显示位数与精度适配，实在放不下才缩小字号，且内容不得重叠、截断或出现省略号 —— 因为宽度随数字跳动会让余光扫读时窗口来回晃动。
- C27. 悬浮窗的今日卡顿数字入口默认隐藏（默认皮肤为 `frost` 霜雪冰晶主题），可由用户控制显示或隐藏并记住选择；隐藏时同步收起该入口及其占位（窗口相应收窄），重新显示时恢复原有分栏宽度与位置 —— 因为用户日常更倾向先用清爽紧凑的悬浮窗看核心负载与网速，需要时再打开卡顿数字入口。
- C28. 单独分发 `find-stutter.exe` 时必须开箱即用，不依赖外部 `skins/` 目录或 `config.toml`：全部内置皮肤及其装饰素材随可执行文件内嵌可用（同目录存在磁盘 `skins/` 时仍允许外部覆盖），且缺少 `config.toml` 时 GUI、CLI 与后台服务必须读写同一个数据库——数据库默认固定在受保护的 `C:\ProgramData\FindStutter\stutter.db`（后台服务写入、普通用户只读），界面偏好等状态文件固定在 `%LOCALAPPDATA%\FindStutter`，相对 `db_path` 也一律锚定该受保护目录而不再按主程序目录解析 —— 因为用户下载单个 exe 放到任意目录双击就应看到全部皮肤并正常采集，同时高权限后台服务不得打开普通用户可写的数据库目录，也不能因服务工作目录在 System32 而失效。
- C29. 卡顿判定的核心标准是“操作不了电脑”（如桌面/系统冻结导致鼠标或输入无法响应、前台软件无响应点击不了、显卡驱动超时或严重内核/换页阻塞），不得仅因 CPU 相对基线突增或未影响操作的正常高负载而误报卡顿 —— 因为用户对卡顿的定义就是操作受阻，正常跑程序不算卡顿，高频误报会让记录失去参考价值。
- C30. 即使用户在远程使用电脑、当时没有直接感受到本地卡顿，系统一旦发生真正会导致操作受阻的卡顿（前台窗口无响应、桌面/系统调度冻结、显卡驱动超时或严重资源阻塞），也必须自动捕获并记录备查，同时不得把电脑休眠唤醒误报为卡顿 —— 因为远程使用时感受不到本地卡顿，仍需要事后查明卡顿原因。
- C31. 系统进入现代待机（S0 Low Power Epoch）或休眠时，后台服务采集循环、调度看门狗与桌面卡顿探针必须真正挂起阻塞、不得继续定时唤醒 CPU；唤醒后立即恢复并重置计时基线，不得产生假卡顿告警 —— 因为本机笔记本仅支持 S0 现代待机，后台服务若继续每秒或每 200ms 唤醒会阻止 CPU 进入深度休眠、导致合盖/待机掉电与发热。
- C32. 卡顿高频探针（桌面交互冻结探针与服务调度看门狗）默认仅在插电时启用（切换电池供电自动暂停、插回电源自动恢复），并向用户提供持久化的总开关与「仅插电启用」开关，改动立即生效且重启后沿用 —— 因为电池模式下高频轮询会额外耗电，用户需要能按需主动开关并记住偏好。
- C33. 提供两种考试/纯净模式：托盘与右键菜单及设置页的「纯净暂停模式」一键隐藏悬浮窗并暂停监控、高频探针与卡顿提醒，再次点击一键恢复；同时提供「彻底退出（停后台服务）」一键停止 `FindStutter` 后台服务并关闭界面与托盘，使本机不残留任何监控进程或服务（提权被拒或停服失败须明确提示、不得假装已彻底退出），重新打开主程序时自动拉起服务并恢复监控 —— 因为普通网考/录屏只需托盘一键隐藏暂停，而严格监考软件会检查后台进程与 Windows 服务，必须能彻底清空且方便考后一键恢复。

## Temporary
