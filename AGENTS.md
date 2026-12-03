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

- 作为个人在 Windows 上日常使用的系统卡顿监控与排障工具，平时通过桌面悬浮小窗随时留意电脑负载、网速与卡顿情况，同时保留历史流量查看与卡顿分析能力（本次先以「进程详情」作为 UI 与交互优化的打样）。
- 「进程详情」在浅色桌面上干净、有主次，扫读效率和观感不输系统任务管理器：带程序图标、去除满屏零值干扰、一眼看出资源消耗强弱和活跃项、折叠与展开状态直觉清晰；应用打开的窗口一并列出但以独立样式与真实进程区分开，不混淆进程数量；日常常用的名称、CPU、内存、专用工作集、网络、累计网络易读顺眼。
- 频繁开关「进程详情」时每次都能立刻回到眼前、不被其他应用压住，并且能找回上次的页面；需要盯着看时也能随时浮在其他应用最上面。
- 在「进程详情」里关掉不需要的程序顺畅省心，包括需要管理员权限的程序在内不再被反复弹窗打断，且每次操作后结果明确可见。
- 采集的卡顿与系统运行数据可供 Agent 直接读取分析，用来找出卡顿原因并做针对处理。

## Constraints

- C1. 仅用户本人使用，运行在 Windows 双屏、浅色桌面环境下 —— 因为这是这款个人工具实际运行的电脑与日常视觉环境。
- C2. 采集的卡顿与系统运行数据必须能让 Agent 直接读取分析 —— 因为用户会直接让 Agent 查数据定位卡顿原因，不做手动导出。
- C3. Windows 上部分程序需要管理员权限才能结束，结束这类程序时不得每次都重复弹出管理员确认，且每次关闭后必须明确反馈是否成功 —— 因为反复弹确认和不知是否关掉会直接打断清理进程的操作。
- C4. 「进程详情」中 PID、磁盘、端口在开发排查时必须仍能查看到，但不应在默认扫读时与常用信息争抢主视野 —— 因为这三项平时很少用，但在开发时会用到。
- C5. 唤起「进程详情」时若已有窗口存在必须直接找回并带到最前面，平常切去其他应用时自动退到后面，特殊时候可切换为浮在其他应用最上面 —— 因为用户在双屏间频繁开关该页面，以前经常被压住找不到。

## Temporary
