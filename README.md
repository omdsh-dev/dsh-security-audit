# dsh-security-audit

DSH 本机安全审计插件 —— 防御性、只读的安全审计 bundle：配置、凭据存储元数据、已安装插件来源、关键路径权限、会话文件结构与网络暴露面，输出脱敏、可复现、可定位的风险报告。

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## 动机

DSH 本地环境承载 API Key、token、会话内容和插件加载边界，误配置（服务监听公网、凭据文件权限过宽、插件来源不可信、会话文件结构异常）会造成真实风险。现有的 `plugin-check` 只做结构/合规检查、`session-health` 只做健康诊断——**安全视角的来源可信度、凭据暴露面、危险能力和路径逃逸**是空白。

本插件以只读方式审计本机 DSH 环境并输出风险报告：**不自动修复、不连接远程、不执行被审计插件、不把"没读到"当作"安全"**。

## 用途

| action | 检查范围 |
|---|---|
| `scan_config` | DSH 配置、profile、env/credentials 元数据（秘密存在性、权限、外部端点） |
| `scan_plugins` | 已安装插件来源、路径、patch、危险能力（eval/网络/进程）、install script、秘密文件 |
| `scan_sessions` | 会话目录权限、symlink 逃逸、zstd 帧结构（解压炸弹预算内） |
| `scan_network` | 监听配置、URL 分类、明文 HTTP、代理路由（不主动联网） |
| `report` | 汇总以上四类，输出 verdict（risk + coverage 双维度） |
| `rules` | 输出规则目录与适用平台 |

安全设计：疑似秘密只返回类型/长度/HMAC fingerprint/路径行号，**完整值永不出现在 canonical 输出**；所有路径经 lstat → realpath → containment 检查；文件数、字节、解压、finding、输出全部有限制；`capability finding` 只提示人工确认、不夸大为漏洞。

> 详细设计（威胁模型、脱敏协议、规则表、测试策略）见 `THREAT-MODEL.md` 与 `DESIGN.md`，将在完成开发后随代码上传。
