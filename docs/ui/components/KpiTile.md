# KpiTile

Dashboard 頂部的指標磚：玻璃面板加上緣 2px 品牌漸層線（`brand-violet` → `brand-magenta` → `brand-pink`），這是全站唯一可見的漸層。

- 標籤：`label` 樣式，英文大寫，例如 `EXPIRING ≤ 30 DAYS`；中文介面可用中文標籤加英文小標。
- 數值：`kpi` 樣式（30px 等寬、tabular-nums）；需要警示時改用 `status-soon` / `status-urgent` / `status-expired` / `status-critical` 色，不加底色。
- 說明行：`ink-muted`，`caption` 樣式（14px），一行為限。
- 一排 3～6 個，等寬排列；點擊整塊進入篩選後的清單。
- 可選擇在右下放迷你折線（sparkline），線色用 `data-cyan`。
