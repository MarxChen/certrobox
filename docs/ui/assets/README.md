# Logos

CertRoboX 的品牌素材：圖形標誌（X 字形 + 軌道 + 勾選圓）與文字標誌（CertRobo**X**，X 為 `wordmark-x` #b034cc），標語 Automate. Secure. Verify.

## 向量檔（介面使用）

- `certrobox-mark-dark.svg`：圖形標誌，深色主題用（較亮的紫 → 桃紅 → 粉紅漸層，在深色底上清楚），610 × 460，透明背景。
- `certrobox-mark-light.svg`：圖形標誌，淺色主題用（較深的紫 → 桃紅漸層），形狀與深色版相同，只有漸層顏色不同。
- `certrobox-favicon.svg`：瀏覽器分頁圖示，32 × 32：深桃紅 `#E0177F` 的圓形上放白色圖形標誌，標誌寬 40px、往上移 3px、依圓形裁切（外圈弧線兩端被裁掉），在深色與淺色分頁列都看得清楚（2026-12-14 修訂；原本是透明底的漸層標誌，在分頁列上不明顯）。

前端的 `BrandMark` 依目前主題用 `<img>` 載入對應的標誌（不內嵌 SVG 標記）；favicon 為 `frontend/public/favicon.svg`。前端的副本在 `frontend/src/assets/brand/` 與 `frontend/public/`（Docker build 讀不到 `docs/`），測試會檢查副本與這裡的檔案一致：更新素材時兩邊一起改。

## 點陣圖（參考用）

- `certrobox-wordmark.png`：品牌識別定稿參考，1048 × 566，黑底，包含文字標誌與標語。介面上請用文字排版重現（`wordmark`、`slogan` 樣式），不要直接貼圖。
- `certrobox-mark.png`：圖形標誌的透明背景點陣版，1362 × 1034（由原稿去白底產生）。介面已改用 SVG，留作參考。
- `certrobox-mark-original.png`：圖形標誌第一版原稿，1304 × 1046 點陣圖，含白色背景。

## 使用規則

- 最小顯示高度 24px，四周留標誌高度 25% 的空白；不可拉伸、加陰影或改色。
- 待補：單色版（深色底用白、淺色底用 `brand-violet`），以及 180 / 512px 的 PNG 圖示（行動裝置主畫面）。
