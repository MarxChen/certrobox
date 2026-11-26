# GlassPanel

HUD 風格的容器：半透明 `glass-fill`、1px `glass-border` 細邊（深色為螢光青）、`radius-lg` 圓角，搭配 `backdrop-filter: blur(10px)`。**平面，不加外光暈。**

**用在**：KPI 磚、Dashboard 區塊、頂欄、側邊選單、對話框、推送任務卡。

**不要用在**：資料表、長表單、稽核 Log 這類長時間閱讀的區域，那些改用實心 `bg-100`。

- 面板後面只能是 `bg-000` 或品牌色的柔和光斑（radial-gradient，透明度 ≤ 30%），不可放照片或高對比圖案，避免玻璃上的文字對比不足。
- 面板內文字用 `ink` / `ink-muted`，對比以 `bg-000` 為準計算，已達 4.5:1 以上。
- 標題列：左邊 `subtitle` 樣式的標題，右邊放狀態徽章或次要按鈕。
- 不支援 `backdrop-filter` 的瀏覽器會退回半透明底色，仍可閱讀。
- Naive UI：`NCard` 以 themeOverrides 設 `color` = `glass-fill`、`borderColor` = `glass-border`、`borderRadius` = `radius-lg`，再加 class 補上 backdrop-filter 與光暈。
