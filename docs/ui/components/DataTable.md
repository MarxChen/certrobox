# DataTable

清單畫面的主角：緊湊密度（列高 `row-compact` 32px、`table` 樣式 14px），放在白色卡片裡（`bg-100`、`radius-lg`、`shadow-card`）。

- 表頭：`bg-100` 底、`label` 樣式（13px、600、`ink-muted`），**不轉大寫、不加字距**；下方 1px `hairline`。
- 列線：1px `hairline`；hover 列 `bg-200`；選取列 `bg-300`。
- 數字欄（剩餘天數、綁定數）靠右、`code` 樣式等寬字；剩餘天數依門檻用 `status-soon` / `status-urgent` / `status-expired` 色。
- 名稱、指紋、序號、IP、日期用 `code` 樣式；名稱欄是連到明細頁的 `accent` 連結（例外：拓撲圖的關聯清單點名稱是篩選拓撲圖，明細頁在操作欄，見 `TopologyCanvas.md`，M5 WP-2f）。
- 狀態欄放一個 StatusBadge；操作欄放表格內按鈕（tiny 外框，刪除用 `danger`）。
- 第一欄與「操作」欄固定（pin），橫向捲動時黏在兩側。
- **欄位功能（不變）**：拖拉表頭換位置、拖拉表頭右緣調寬度（雙擊還原）、「欄位」按鈕開啟欄位設定，可勾選顯示或隱藏、上下移動；設定存在個人偏好。
- 分頁列在表格卡片底部，**靠左**：頁碼 → 每頁筆數（20／50／100／200）。總筆數在表格上方工具列（「共 N 張」）。2026-12-21 修訂（M5 WP-2d 後續修正）：原寫「左邊筆數、右邊頁碼」，畫面一直放在右下角，依設計原則 4 改為全部靠左。
- 寬鬆密度 `row-comfortable` 40px，偏好存在個人設定。
- Naive UI：`NDataTable` `size="small"`、`:single-line="true"`；themeOverrides 設 `thColor` = `bg-100`、`tdColorHover` = `bg-200`、`borderColor` = `hairline`、`borderRadius` = `radius-lg`。
