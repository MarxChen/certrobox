# DataTable

清單畫面的主角：預設緊湊密度（列高 `row-compact` 32px、`table` 樣式 14px 字），一頁能看 20 筆以上。

- 表格底是實心 `bg-100`，**不使用玻璃效果**，確保長時間閱讀的對比與清晰度。
- 表頭：`bg-200` 底、`label` 樣式（13px，比儲存格小 1px；字距 0.08em、英文大寫、`ink-muted`）。
- 數字欄（剩餘天數、筆數）靠右、等寬字（`font-mono` 13px、tabular-nums）。
- 列高：儲存格內距上下 4px，加 1px 分隔線後，32px 列內容高 23px，容得下 14 / 20 的字與 22px 的徽章、按鈕。
- 指紋、序號、trace_id、IP/CIDR 用 `code` 樣式（`crx-mono`），過長時截斷並提供複製按鈕，完整值放在 tooltip 或詳細抽屜。
- 狀態欄放一個 StatusBadge；名稱欄是連到詳細頁的 `brand-violet` 連結。
- hover 列：`bg-200`；選取列：`bg-300`。
- 使用者可切換「寬鬆」密度（`row-comfortable` 40px），偏好存在個人設定。
- Naive UI：`NDataTable` 設 `size="small"`、`:single-line="true"`，並以 themeOverrides 把 `thColor`、`tdColor`、`borderColor`、`tdColorHover` 對到上列 token。
