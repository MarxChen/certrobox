# Breadcrumb（功能路徑導覽）

- 位置：內容區最上方、頁面標題之上。頂層頁面也顯示一層（目前頁面）。
- 每一層是一顆膠囊（`crx-crumbs__item`）：高 28px、`bg-100` 底、`shadow-card`、`caption` 字。第一層帶該功能的選單圖示（16px）。
- 層與層之間用 chevron-right 圖示（`ink-faint`）分隔，不再用箭頭色塊（取代 v1 的 Powerline 樣式，Q-23 結案）。
- 上層：`ink-muted` 字，可點，hover 與鍵盤 focus 時文字改 `accent`，focus 另有 `focus-ring` 外框。群組層（例如「推送」）不可點。
- 目前層：`ink` 字、600，不可點；明細頁的物件名稱用 `code` 樣式（例如 `www.example.com.tw`、`#1042`）。
- 寬度 ≤ 640px 只顯示最後兩層。
- 回上一層保留清單的篩選與捲動位置（行為不變）。
