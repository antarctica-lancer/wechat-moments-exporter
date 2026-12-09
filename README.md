# 朋友圈图片恢复工具

从本地备份中重现您因为三天可见或被分组而看不到的朋友圈。支持 iPhone（iMazing / iTunes / Finder 等）未加密备份、华为 HiSuite 备份以及 OPPO / 一加 / realme ColorOS 助手电脑备份。

> **重要**
> 本工具仅用于导出您本人合法持有的本地备份数据，不上传任何信息，也不修改原始备份文件。请您自行确保对所处理的数据拥有合法权利。

---

## 工作原理

微信客户端在浏览朋友圈时，会将已加载动态的元数据缓存到本地数据库中（iOS 为 `wc*_*.db`，安卓为 `SnsMicroMsg.db`），其中包括图片的url、访问令牌及ISAAC-64密钥。

微信的朋友圈图片存储在独立的CDN服务器上，其访问权限与后续设置的朋友圈可见范围（例如“最近三天可见”或某个分组可见）相互独立。本工具通过解析本地备份数据库中的缓存记录，直接向CDN请求图片并在本地完成解密与重命名。

> **注意**
> 只能恢复**曾经在手机上浏览过**的朋友圈动态；从未浏览过的动态不会出现在本地数据库中，无法恢复。如果该朋友圈被发布者删除则也无法恢复。

---

## 支持的数据源

| 数据源 | 备份来源 / 形态 | 加密支持 | 通讯录识别 | 限制 |
|---|---|---|---|---|
| **iOS** | iTunes / Finder / iMazing / 爱思（整机目录、App 容器或 `.zip` / `.tar.gz`） | 仅未加密备份 | 自动关联 `WCDB_Contact.sqlite`，显示备注/昵称并区分好友 | 不支持加密备份 |
| **华为** | HiSuite 备份目录（含 `info.xml` 与 `com.tencent.mm*.tar`） | 支持加密（需密码） | `EnMicroMsg.db` 加密，仅显示 `wxid`（提供最近 20 条动态预览辅助辨认） | 不支持 HarmonyOS NEXT |
| **欧加系** | ColorOS 助手电脑备份（含 `App/` 下 `5AA5` 容器，支持单文件与批次 ZIP） | 支持加密（需密码）与未加密 | 同上，仅显示 `wxid` | 需备份时勾选微信应用数据 |
| **现成数据库** | 单个 `wc*_*.db` 或 `SnsMicroMsg.db` | 仅未加密库 | iOS 库自动查找同级通讯录；安卓仅 `wxid` | 不支持加密聊天库 |

已实测设备：iPhone 6s Plus、华为 Mate 20 Pro、一加 13。

---

## 使用

- **Windows 离线包**：从 Releases 下载压缩包，解压到较短路径后运行 `双击运行.bat`（内嵌未签名便携版 Python，如遇 Defender 拦截放行即可）。
- **源码运行**（Python 3.8+）：
  ```bash
  pip install -r requirements.txt
  python src/main.py
  ```
- **命令行单人导出**（直接指定 `.db`，自动识别 iOS / 安卓）：
  ```bash
  python src/backup_one.py <wxid> <输出目录> <数据库路径>
  ```

导出结果按发布者分目录保存：自动执行解密、嗅探真实扩展名并还原文件发布时间戳，同时生成 `_list.csv`（动态清单）、`_manifest.json`（进度记录）和 `_failures.txt`（失败链接）。

---

## 项目结构与构建

```text
.
├── build.py                      # Windows 离线发行包构建
├── requirements.txt
├── src/
│   ├── main.py                   # 交互式 TUI
│   ├── backup_one.py             # 命令行单人导出
│   ├── ios_find.py               # iOS 多形态备份定位
│   ├── android_prep.py           # HiSuite流式解密与抽库
│   ├── coloros_prep.py           # ColorOS助手流式解密与抽库
│   ├── sns_db.py                 # 安卓 / iOS朋友圈库与iOS通讯录解析
│   ├── downloader.py             # 拉取、退避、断点续传与时间戳还原
│   ├── isaac64.py                # ISAAC-64 解密与图片格式嗅探
│   ├── naming.py                 # 文件名清洗、截断与去重
│   └── ui.py                     # 终端界面组件
├── tests/test_core.py            # 单元测试
└── third_party/kobackup-decrypt/ # 华为备份解密组件
```

运行测试与打包离线发行包（产物输出至 `dist/`）：

```bash
python -m unittest discover -s tests
python build.py --version 1.1.0                # 可加 --proxy http://127.0.0.1:7897
```

---

## Credits & Third-Party

- [kobackup-decrypt](https://github.com/uncognic/kobackup-decrypt) 华为 HiSuite 备份解密逻辑与密钥派生
- [coloros-pctool-backup-decrypt](https://github.com/djasdh/coloros-pctool-backup-decrypt) ColorOS 助手备份解密逻辑
- [pycryptodome](https://www.pycryptodome.org/) AES 加解密基础库
- Python 嵌入式发行版

## License

MIT
