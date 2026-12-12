# Card

v2 的基本容器，取代 v1 的 GlassPanel（玻璃面板已退場）。

- `bg-100` 實心底、`radius-lg`（16px）、`shadow-card`、內距 `space-5`（24px）。淺色主題不畫框，靠極淡陰影與冷灰頁面底區分；深色主題的 `shadow-card` 含一圈 1px `hairline`，因為深底上看不出陰影。
- 標題列：左邊 `title` 樣式標題（可接狀態徽章或計數 tag），右邊放 `caption` 說明或文字按鈕；下方 1px `hairline` 分隔。
- 卡片之間間距 `space-4`（16px）。
- 明細頁：物件標題卡（名稱、狀態、主要動作）→ 分頁籤卡 → 內容卡，各自獨立。
- Naive UI：`NCard` themeOverrides `color` = `bg-100`、`borderRadius` = `radius-lg`、`boxShadow` = `shadow-card`，淺色 `borderColor` 透明。
