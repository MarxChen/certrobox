# StatusBadge

憑證與推送狀態的徽章，一律「圓點形狀 + 顏色 + 文字」三者並用，不只靠顏色表達。

## 對應表

| 嚴重度 | 類別 | 憑證到期 | 推送 / 確認 | Token |
| --- | --- | --- | --- | --- |
| 1 | 綠 `crx-status--valid` | 有效（> 30 天） | 已確認新憑證 | `status-valid` / `-bg` |
| 2 | 黃 `crx-status--soon` | 即將到期（8～30 天） | — | `status-soon` / `-bg` |
| 3 | 橘 `crx-status--urgent` | 緊急（≤ 7 天） | 未確認（推送前連不到） | `status-urgent` / `-bg` |
| 4 | 桃紅 `crx-status--expired` | 已過期 | 已回滾（推送後非新憑證，已自動退回並確認為舊憑證） | `status-expired` / `-bg` |
| 5 | 紅 `crx-status--critical` | 憑證無效（鏈不完整、私鑰不符） | 推送失敗、回滾失敗（已鎖定自動推送） | `status-critical` / `-bg` |
| — | 藍 `crx-status--running` | — | 推送中、檢測中、排程中 | `status-running` / `-bg` |
| — | 灰 `crx-status--unknown` | 未檢測 | 已停用 | `status-unknown` / `-bg` |

## 規則

- 文字寫「狀態 · 數值」，例如「緊急 · 5 天」；表格欄寬不夠時只留狀態詞，數值放到旁邊的等寬欄位。
- 圓點形狀隨嚴重度變尖：圓（有效、即將到期）→ 方（緊急）→ 菱形（已過期）→ 三角（紅）；未知為空心圓。色覺辨識困難的使用者也能分辨。
- 桃紅與紅的亮度相近，所以兩者一定搭配不同文字與形狀。品牌粉紅 `brand-pink` 不可拿來當狀態色。
- 一列只放一個主狀態徽章；其他資訊用 `ink-muted` 文字。
- Naive UI 實作：用 `NTag`（`size="small"`、`bordered=false`）並以 `color` prop 帶入 `status-*` 與 `status-*-bg` 的值，或直接套 `crx-status` class。
