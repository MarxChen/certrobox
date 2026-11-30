# CertRoboX

**Automate. Secure. Verify.**

憑證派送與檢測平台的介面規範。風格是 **Holographic HUD × Dark Neon Glassmorphism**：深色為主場景，品牌色是 Logo 的紫 → 桃紅 → 粉紅漸層，資料區塊保持緊湊、清楚、好掃讀。

> 版本 v1.3（2026-11-26）。依 Logo 第一版、使用者指定的色彩偏好與參考風格建立；v1.1 把深色主題底色加深、文字與強調色提亮；v1.2 卡片改為平面（取消光暈），深色主題互動色改為螢光青；v1.3 依手動驗證回饋，字級整體放大一級、輸入框預設有框線（`input-border`）、主要按鈕深淺主題都用白字。圖形標誌已有 SVG 向量檔（深色／淺色主題各一）與 SVG favicon。

## 設計原則

1. **資料優先，平面為主。** 卡片一律平面：1px 細邊框、不加外光暈；半透明玻璃只用在頂欄、側欄、KPI 卡片。表格、表單、稽核 Log 一律放在實心底上，長時間閱讀不疲勞。
2. **狀態一眼可辨。** 憑證狀態用固定的五級顏色（綠 → 黃 → 橘 → 桃紅 → 紅），並同時用形狀與文字表達，色弱也能辨識。
3. **緊湊但不擁擠。** 表格列高 32px、14px 字，一頁 20 筆以上；間距走 4px 格線。
4. **品牌色節制使用。** 互動強調色是 `accent`：深色主題為螢光青 #2ef2ff（連結、選取、卡片重點邊框、關聯圖連線），淺色主題為品牌紫。紫 → 桃紅 → 粉紅漸層只出現在 Logo、KPI 上緣線、主要按鈕（紫底）。
5. **深淺兩套都要能用。** 預設跟隨系統，使用者可切換「系統 / 深色 / 淺色」。每個顏色在兩個主題都通過 4.5:1 對比。

## 色彩

### 品牌

| Token | 深色 | 淺色 | 用途 |
| --- | --- | --- | --- |
| `brand-violet` | #b79cff | #7c3aed | 品牌漸層起點、圖表 |
| `brand-magenta` | #d946ef | #a21caf | 漸層中段、圖表第二序列 |
| `brand-pink` | #ec4899 | #db2777 | 漸層終點、主要按鈕底部光邊 |
| `accent` | #2ef2ff（螢光青） | #7c3aed | 互動強調：連結、選取、重點邊框、關聯圖連線 |
| `primary` | #7c3aed | #7c3aed | 主要按鈕底色（白字 5.7:1） |
| `primary-hover` | #8645f2 | #6d28d9 | 主要按鈕 hover（白字：深色 5.1:1、淺色 7.1:1） |
| `primary-pressed` | #6d28d9 | #5b21b6 | 主要按鈕按下（白字：深色 7.1:1、淺色 9.0:1） |
| `on-primary` | #ffffff | #ffffff | 主要按鈕文字，深淺主題都用白字 |
| `primary-disabled` | #2a2358 | #e2dcf2 | 停用的主要按鈕底色（實心，不用透明度淡化） |
| `on-primary-disabled` | #c3bde6 | #4a4466 | 停用的主要按鈕文字（深色 7.9:1、淺色 6.8:1） |
| `data-cyan` | #22d3ee | #0e7490 | HUD 數據強調、圖表主序列、「進行中」 |

**品牌漸層** = `linear-gradient(90deg, brand-violet, brand-magenta, brand-pink)`。不要鋪在大面積背景或文字底下；需要大面積氛圍時，用 `bg-300` 或品牌紫的柔和光斑（radial-gradient，透明度 ≤ 30%）。

### 表面與文字

| Token | 深色 | 淺色 | 用途 |
| --- | --- | --- | --- |
| `bg-000` | #05040d | #f6f4fb | 頁面背景 |
| `bg-100` | #0d0b1d | #ffffff | 實心面板、表格、輸入框 |
| `bg-200` | #15122e | #f1eefa | 表頭、hover（含側欄） |
| `bg-300` | #201b45 | #e7e2f6 | 按下、選取列、tag |
| `nav-selected-bg` | #2c1f53 | #efe7fd | 側欄選取項目底色，上面用 `accent`（深色 10.7:1、淺色 4.75:1） |
| `crumb-border` | #c9b5ff | #240054 | 路徑導覽色塊的 1px 外框，對相鄰底色 ≥ 3:1 |
| `glass-fill` | 66% 不透明的 #15122e | 72% 不透明的白 | 玻璃面板填色 |
| `glass-border` | 螢光青 26% | 紫 16% | 玻璃面板 1px 光邊 |
| `hairline` | #241f4a | #e2dcf2 | 分隔線 |
| `input-border` | #6a6399 | #857fa3 | 可輸入元件的預設框線（中性色；在 bg-000 / 100 / 200 上都 ≥ 3:1） |
| `input-border-hover` | #8f88c2 | #5b5578 | 可輸入元件 hover 框線；focus 時改用 `accent` 框線加 `glow-focus` |
| `ink` | #f8f6ff | #1b1533 | 主要文字 |
| `ink-muted` | #c3bde6 | #5b5578 | 次要文字、表頭 |
| `ink-faint` | #9a93c4 | #6e6890 | placeholder、時間戳 |

### 狀態（五級嚴重度 + 兩個中性）

| 級 | 顏色 | Token | 憑證 | 推送 / 確認 |
| --- | --- | --- | --- | --- |
| 1 | 綠 | `status-valid` | 有效（> 30 天） | 已確認新憑證 |
| 2 | 黃 | `status-soon` | 即將到期（8～30 天） | — |
| 3 | 橘 | `status-urgent` | 緊急（≤ 7 天） | 未確認（推送前連不到，不回滾） |
| 4 | 桃紅 | `status-expired` | 已過期 | 已回滾（推送後非新憑證，已自動退回） |
| 5 | 紅 | `status-critical` | 憑證無效（鏈不完整、私鑰不符） | 推送失敗、回滾失敗（已鎖定自動推送） |
| — | 藍 | `status-running` | — | 推送中、檢測中、排程中 |
| — | 灰 | `status-unknown` | 未檢測 | 已停用 |

- 每個狀態都有對應的 `-bg` 底色 token，給徽章與列底使用。
- 到期門檻（30 / 7 天）是預設值，實際依客戶的 `expiry_threshold_days` 設定。
- 紅色只留給「需要人立刻處理」的事。桃紅與紅亮度相近，一定搭配不同文字與形狀（見 StatusBadge）。

## 字體

| 樣式 | 字型 | 大小 / 行高 | 用途 |
| --- | --- | --- | --- |
| `display` | Noto Sans TC 600 | 30 / 38 | 登入頁、Dashboard 頁首 |
| `title` | Noto Sans TC 600 | 20 / 28 | 頁面、卡片標題 |
| `subtitle` | Noto Sans TC 600 | 16 / 24 | 區塊、對話框標題 |
| `body` | Noto Sans TC 400 | 15 / 24 | 內文、表單、輸入框、側邊選單 |
| `caption` | Noto Sans TC 400 | 14 / 20 | 次要說明、提示文字、KPI 說明行（比 `body` 小 1px） |
| `button` | Noto Sans TC 600 | 14 / 20 | 按鈕文字 |
| `table` | Noto Sans TC 400 | 14 / 20 | 表格儲存格 |
| `label` | Noto Sans TC 600，字距 0.08em | 13 / 18 | HUD 標籤、表頭（英文大寫；比 `table` 小 1px） |
| `badge` | Noto Sans TC 600 | 13 / 22 | 狀態徽章（比 `table` 小 1px） |
| `kpi` | JetBrains Mono 600 | 30 / 36 | KPI 大數字 |
| `code` | JetBrains Mono 400 | 13 / 18 | 指紋、序號、trace_id、IP（比 `table` 小 1px） |

- v1.3 字級整體放大一級；次要說明、表頭與等寬數據比所在處的內文小 1px。表格列高維持緊湊 32px / 寬鬆 40px：32px 列扣掉上下 4px 內距與 1px 分隔線，內容高 23px，容得下 20px 行高的表格字與 22px 高的徽章。
- 每個樣式都以 CSS 變數 `--type-<name>-size` / `-line` / `-weight` 提供，元件樣式不寫死字級。
- 兩種字型都從 Google Fonts 載入。**正式 appliance 是離線環境**，實作時要把字型檔打包進前端（`@fontsource/noto-sans-tc`、`@fontsource/jetbrains-mono`），不要依賴外部 CDN。
- 所有數字欄位開啟 `font-variant-numeric: tabular-nums`，上下對齊。

## 間距、圓角、尺寸

- 間距 4px 格線：`space-1` 4 · `space-2` 8 · `space-3` 12 · `space-4` 16 · `space-5` 24 · `space-6` 32。
- 圓角：`radius-sm` 4（徽章）· `radius-md` 8（按鈕、輸入框）· `radius-lg` 14（卡片、對話框）· `radius-pill`（開關、chip）。
- 尺寸：`row-compact` 32（表格預設）· `row-comfortable` 40（寬鬆模式）· `control-height` 32 · `sidebar-width` 220（收合 64）。

## 效果

- `glow-brand`：卡片陰影。深色主題為 none（平面），淺色只留極淡陰影。不使用外光暈。
- `glow-focus`：焦點環，所有可互動元件都要有，不可移除。
- `elevation-overlay`：對話框、下拉、抽屜。
- 玻璃：`backdrop-filter: blur(10px)`，只用在頂欄、側欄、KPI。
- 動態：只用在狀態變化（推送中的脈動、數值更新的淡入），時間 150～250ms；尊重 `prefers-reduced-motion`。

## 版面

- 頂欄（玻璃）：左側收合按鈕（漢堡圖示）、圖形標誌 + 文字標誌 CertRobo**X**，右側主題切換（系統 / 深色 / 淺色）、使用者選單。
- 側欄（玻璃）：220px，可收合為 64px 只顯示圖示；固定在視窗內，內容捲動時不跟著捲。
  - 選取項目：`nav-selected-bg` 底，左右各一道 2px `accent` 的「[ ]」，文字與圖示用 `accent`。hover 為 `bg-200` 底。
  - 有子項被選取的父選單：文字、圖示與展開箭頭用 `accent`；展開時不加底色，收合成圖示列時與選取項目相同（底色加「[ ]」）。
  - 子選單：項目前以 1px `ink-faint` 畫樹狀分支線（非最後一項「├」、最後一項「└」），垂直線連到父選單圖示下方。收合時的浮出選單不畫分支線。
- 內容區：`bg-000` 背景，左右 `space-5`；KPI 磚一排 3～6 個，下面是實心資料表。
- 手機寬度：側欄預設收合，篩選欄位改成單欄。

### 路徑導覽

- 位置在頁面標題上方；每一層一個箭頭色塊，高 28px、字級 `body`，箭頭寬 9px，色塊之間沿箭頭留 2px 底色。寬度 ≤ 640px 只顯示最後兩層。
- 上層與群組層：`bg-300` 底、`ink-muted` 字；可點的上層 hover 與鍵盤 focus 時文字改 `accent`。群組層不可點。
- 目前這一層：深色主題為 `primary` 底、`on-primary` 白字；淺色主題為 `accent`（品牌紫）底、白字。
- 外框：1px `crumb-border`，完整沿著箭頭與凹口。深色主題只有上層與群組層有框；淺色主題所有色塊（含目前這一層）都有框。
- focus 外框（`focus-ring`）畫在色塊外，不可被箭頭形狀裁切。

## 圖示

- 使用線條圖示（outline，1.5px 線寬），與 Naive UI 搭配建議 `@vicons/ionicons5` 或 `@vicons/tabler`，全站只用一套。
- 圖示顏色跟隨文字（`ink` / `ink-muted`），狀態圖示跟隨狀態色。
- 不使用 emoji。

## 品牌識別

**文字標誌**：CertRobo**X**，粗體無襯線字。「CertRobo」用 `ink`，最後的「X」用 `wordmark-x`（#b034cc），呼應圖形標誌的 X。字樣固定，不拆開、不改大小寫、不加空格。

**標語**：Automate. Secure. Verify.（三個詞、各帶句點，用 `ink-muted`，放在文字標誌下方。）中文情境可補一句說明「自動換證・推送確認・失敗回滾」，但標語本身不翻譯。

| 素材 | 檔案 | 用途 |
| --- | --- | --- |
| 品牌識別稿 | `docs/ui/assets/certrobox-wordmark.png` | 文字標誌與標語的定稿參考（黑底） |
| 圖形標誌（深色主題） | `docs/ui/assets/certrobox-mark-dark.svg` | X + 軌道 + 勾選圓，向量檔，較亮的漸層，深色主題用 |
| 圖形標誌（淺色主題） | `docs/ui/assets/certrobox-mark-light.svg` | 同一形狀，較深的漸層，淺色主題用 |
| favicon | `docs/ui/assets/certrobox-favicon.svg` | 瀏覽器分頁圖示，32 × 32 向量檔 |
| 圖形標誌（透明底點陣） | `docs/ui/assets/certrobox-mark.png` | 點陣參考，介面已改用 SVG |
| 圖形標誌（原稿） | `docs/ui/assets/certrobox-mark-original.png` | 第一版原稿，白底點陣圖 |

**使用方式**

- 頂欄：圖形標誌（24px 高）+ 文字標誌（`wordmark` 樣式 20px），兩者間距 `space-2`。
- 登入頁：圖形標誌 64px + 文字標誌 40px，下方標語（`slogan` 樣式）。
- 文字標誌在介面上直接用文字排版（`wordmark` 樣式 + 兩段顏色），不必用圖檔，深淺主題都清楚。
- 圖形標誌周圍至少留標誌高度 25% 的空白；最小顯示高度 24px；不可拉伸、加陰影或改色。
- 介面一律用 SVG 向量檔：依目前主題切換深色版／淺色版，以 `<img>` 載入；favicon 用 `certrobox-favicon.svg`。
- 登入後頁面的左上角：圖形標誌 + 文字標誌，點擊回到總覽。

## 實作（Vue 3 + Naive UI）

1. 所有顏色、間距、圓角以 CSS 變數提供（由本系統的 tokens 產生），放在 `frontend/src/styles/tokens.css`，`[data-theme="dark"]` 與 `[data-theme="light"]` 各一組。
2. Naive UI 用 `darkTheme` 與預設主題切換，並各給一份 `themeOverrides`：
   - `common.primaryColor` = `primary`，`primaryColorHover` / `primaryColorPressed` 對應 token
   - `common.bodyColor` = `bg-000`，`cardColor` = `bg-100`，`borderColor` = `hairline`
   - `common.textColor1/2/3` = `ink` / `ink-muted` / `ink-faint`
   - `common.fontFamily` = `font-sans`，`fontFamilyMono` = `font-mono`
   - `common.fontSize` / `fontSizeMedium` = `body`，`fontSizeSmall` = `table`，`fontSizeTiny` = `code`
   - `common.borderRadius` = `radius-md`，`heightMedium` = `control-height`
   - `DataTable.thColor` = `bg-200`，`tdColorHover` = `bg-200`，`fontSizeSmall` / `lineHeight` = `table`
   - 可輸入元件（`Input`，含 DatePicker、InputNumber 內的輸入框；`InternalSelection`；`Checkbox`；`Radio`）：預設 `input-border`、hover `input-border-hover`、focus `accent` 框線加 `glow-focus`。Naive UI 深色主題預設沒有框線，一定要覆寫。
   - `Button`：主要按鈕 `textColor*Primary` 一律 `on-primary`（深色主題 Naive UI 預設是黑字，要覆寫）；停用時 `colorDisabledPrimary` = `primary-disabled`、`textColorDisabledPrimary` = `on-primary-disabled`，並取消停用的透明度。
3. 主題偏好：`system | dark | light`，存在使用者個人設定（後端），未登入時讀 localStorage，預設 `system`（跟隨 `prefers-color-scheme`）。
4. 狀態徽章、玻璃面板、KPI 磚、緊湊表格的樣式見 `docs/ui/components/*.md` 與 `docs/ui/components.css`。

---

本資料夾是「CertRoboX 設計規範」（Claude 上的設計系統）的匯出副本，正本在外部。要修改設計請先改正本再重新匯出，不要直接改這裡。
