# StatusBadge

狀態徽章，一律「圖示 + 顏色 + 文字」三者並用。

## 對應表

| 嚴重度 | 類別 | 圖示（Tabler） | 憑證到期 | 推送 / 確認 | Token |
| --- | --- | --- | --- | --- | --- |
| 1 | 綠 `crx-status--valid` | circle-check | 有效 | 成功、已確認新憑證、正常 | `status-valid` / `-bg` / `-on` |
| 2 | 黃 `crx-status--soon` | clock | 即將到期 | — | `status-soon` / `-bg` |
| 3 | 橘 `crx-status--urgent` | alert-triangle | 緊急 | 未確認（推送前連不到） | `status-urgent` / `-bg` |
| 4 | 粉紅 `crx-status--expired` | calendar-x | 已過期 | 已回復（已自動退回舊憑證） | `status-expired` / `-bg` |
| 5 | 紅 `crx-status--critical` | alert-circle | 憑證無效 | 推送失敗、回滾失敗 | `status-critical` / `-bg` |
| — | 藍 `crx-status--running` | refresh | — | 推送中、檢測中、排程中 | `status-running` / `-bg` |
| — | 灰 `crx-status--unknown` | help-circle | 未檢測 | 已停用 | `status-unknown` / `-bg` |

## 規則

- 膠囊形（`radius-pill`），高 22px，`badge` 樣式；左側 14px 圖示跟隨文字色。
- 淺色主題：粉彩底加深色字（對比 6.2～9.5:1）。深色主題：深色底加淺色字（8.3～13.3:1）；有效是實心 GitHub 綠底 #238636、白字（4.6:1）、#3fb950 框。
- 文字寫「狀態 · 數值」，例如「緊急 · 5 天」；欄寬不夠時只留狀態詞。
- 一列只放一個主狀態徽章。品牌色不可當狀態色。
- Naive UI：直接套 `crx-status` class，不用 `NTag` 的顏色 prop。
