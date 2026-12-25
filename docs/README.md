# 文件索引

## 權威順序

依 [decisions.md](decisions.md)「治理決策（2026-12-02）」D4：

1. 原始設計 v5 是系統設計基準。
2. 專案負責人正式核准的後續決策，在其適用範圍內優先於原始設計的舊文字。
3. 尚未核准或互相矛盾的事項，暫停相關實作並提出確認。
4. Repository 現況不自動等於正式規格。

介面的正式規範是 Design System v2（2026-12-12 核准，取代 v1.3；見 decisions.md「UI v2：Design System v2 改版」）。按鈕依 D5。

## Repository 內的文件

| 文件 | 內容 | 修改方式 |
| --- | --- | --- |
| [design.md](design.md) | 原始設計的匯出副本，目前為 v4；v5 尚未匯出 | 不直接修改。專案負責人更新原始設計後重新匯出 |
| [decisions.md](decisions.md) | 各 Milestone 的實作決策（含 M2 憑證庫資料表）、治理決策 D1～D8、Claude Code 設定、Git 角色 | 新的實作決策由 Claude Code 補入；★ 項目依 D4 分類 |
| [status.md](status.md) | Repository 實作進度（唯一持續更新的進度表） | 依該文件的「更新規則」 |
| [ui/](ui/) | Design System v2 的正本（README、tokens.json、components.css、元件說明、品牌素材；2026-12-13 起，V2-Q5 修訂） | 經專案負責人核准後在 PR 中修改，並記入 decisions.md。更新後在前端執行 `npm run tokens` |
| `connectors/<設備>.md` | 各設備的版本、API、所需權限。已有：[connectors/proxmox.md](connectors/proxmox.md)（M4 WP-5b，PVE249 實機驗證）、[connectors/fortigate.md](connectors/fortigate.md)（M4 WP-6，FG-VM 實機驗證）、[connectors/fortiweb.md](connectors/fortiweb.md)（M5 WP-2，讀取路徑經唯讀診斷驗證，寫入待實機驗證）、[connectors/fortiadc.md](connectors/fortiadc.md)（M5 WP-4，讀取、匯入與換群組成員經實驗室探測確認，完整推送待實機驗證）；其他設備 **Planned** | 對應的 Connector 有變時更新 |
| `deploy.md`、`upgrade.md`、`install.md` | 部署、升級、安裝手冊（**Planned**，M7 起） | 對應功能有變時更新 |
| [../README.md](../README.md) | 專案說明、開發環境、指令 | 功能、安裝方式、設定有變時，與程式同一個 PR 更新 |
| `../CHANGELOG.md` | 版本紀錄 | 由 release-please 產生，不手動修改 |

Claude Code 的設定：[../CLAUDE.md](../CLAUDE.md)；共用權限、規則與 Skills 在 `../.claude/`。

## Repository 外的資料

| 資料 | 說明 |
| --- | --- |
| 原始設計 v5 | 系統設計基準。Markdown 匯出版不含內嵌的「系統架構」「推送流程」兩張圖 |
| 外部整理文件 00～04 | 原始設計 v5、開發指引 v2、DS v1.3 的摘要與索引；04 §9 是所有待確認事項（Q 編號）的唯一清單 |
| 開發指引 v2 | 開發環境、Claude Code 規範、各 Milestone 原始提示詞（Step 5）。目前開發主機上沒有原文，只能引用外部整理文件的摘要 |
| Design System v1.3 完整素材 | 原始壓縮檔共 33 個檔案；repo 的 `ui/` 只有其中一部分。目前開發主機上沒有完整素材。v2 起 `ui/` 依核准的 DS v2 產生，而且 `ui/` 就是正本，外部沒有 v2 的原始檔（V2-Q5，2026-12-13 修訂） |

外部整理文件與原始設計 v5 有存取權時位於 `../certrobox-reference/`（與 repo 同層）。
