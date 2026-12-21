# CertRoboX

**Automate. Secure. Verify.**

憑證派送與檢測平台的介面規範。v2 的風格是**柔和的企業主控台**：浮動深色側欄、冷灰頁面底、白色大圓角卡片、粉彩狀態徽章。資料區塊保持緊湊、清楚、好掃讀。

> 版本 v2（2026-12-12）。依 Stitch 探索的畫面改版（專案負責人 2026-12-12 核准 V2-Q1～Q7），取代 v1.x 的 Holographic HUD 玻璃風格。Logo 與文字標誌不變。v1.x 的玻璃面板、箭頭色塊路徑導覽、側欄「[ ]」與樹狀線已退場。

## 設計原則

1. **資料優先。** 表格、表單、明細一律放在實心白卡片（深色為深石板色）上，長時間閱讀不疲勞。不使用玻璃與光暈。
2. **狀態一眼可辨。** 狀態徽章一律「圖示 + 顏色 + 文字」，色弱也能辨識。
3. **緊湊但不擁擠。** 表格列高 32px、14px 字；間距走 4px 格線，頁面外距 20px。
4. **動作靠近側欄。** 寬螢幕上，內容區的頁面動作、「欄位」按鈕、篩選、分頁與畫板控制一律從左側開始，不放在畫面最右邊或右下角（2026-12-21 擴大到分頁與所有控制，M5 WP-2d 後續修正）。例外：對話框底部的「取消／確定」靠右；頂欄右側的搜尋、通知、使用者選單；表格數字欄靠右對齊（方便比較數字）。新畫面與設計一律照這條。
5. **品牌色只給品牌。** 介面主色是 indigo；Logo 的紫 → 桃紅 → 粉紅只出現在 Logo、文字標誌與登入頁柔光。
6. **深淺兩套都要能用。** 預設跟隨系統，可切換「系統 / 深色 / 淺色」。文字對比 ≥ 4.5:1，框線與圖形 ≥ 3:1。

## 色彩

### 互動

| Token | 深色 | 淺色 | 用途 |
| --- | --- | --- | --- |
| `primary` | #4f46e5 | #4f46e5 | 主要按鈕底色（白字 6.3:1） |
| `primary-hover` | #4338ca | #4338ca | 主要按鈕 hover（白字 7.9:1） |
| `primary-pressed` | #3730a3 | #3730a3 | 主要按鈕按下（白字 9.9:1） |
| `on-primary` | #ffffff | #ffffff | 主要按鈕文字 |
| `primary-disabled` | #262f45 | #e2e8f0 | 停用的主要按鈕底色（實心） |
| `on-primary-disabled` | #a5b0c9 | #475569 | 停用的主要按鈕文字（6.1 / 6.2:1） |
| `accent` | #a5b4fc | #4338ca | 連結、選取、focus 框、分頁籤底線（8.5 / 7.9:1） |
| `danger` | #f87171 | #c62828 | 危險按鈕、表單錯誤（在 bg-100 上 6.1 / 5.6:1） |
| `focus-ring` | indigo-300 70% | indigo 55% | 鍵盤焦點外框 |

### 表面與文字

| Token | 深色 | 淺色 | 用途 |
| --- | --- | --- | --- |
| `bg-000` | #0b0f19 | #edf0f5 | 頁面背景 |
| `bg-100` | #161c2c | #ffffff | 卡片、表格、對話框、輸入框 |
| `bg-200` | #1e263b | #f1f5f9 | hover、次要區塊、搜尋框底 |
| `bg-300` | #2a3347 | #e2e8f0 | 按下、選取列、tag |
| `hairline` | #262f3f | #e2e8f0 | 分隔線、深色卡片框 |
| `input-border` | #6b7894 | #7c8798 | 可輸入元件框線（在 bg-000 / 100 / 200 上 ≥ 3:1） |
| `input-border-hover` | #8b95ad | #475569 | 可輸入元件 hover 框線 |
| `ink` | #f1f5f9 | #1e2430 | 主要文字 |
| `ink-muted` | #a5b0c9 | #475569 | 次要文字、表頭 |
| `ink-faint` | #8b95ad | #5a6578 | placeholder、時間戳（在 bg-000 上 ≥ 4.5:1） |

### 側欄

| Token | 深色 | 淺色 | 用途 |
| --- | --- | --- | --- |
| `sidebar-bg` | #111726 | #1e2430 | 側欄底色（兩個主題都是深色） |
| `sidebar-ink` | #e2e8f0 | #e2e8f0 | 主項目文字 |
| `sidebar-muted` | #94a3b8 | #94a3b8 | 子項目、分組標題 |
| `sidebar-hover` | #1e263b | #2a3242 | hover 底 |
| `nav-selected-bg` | #262f45 | #ffffff | 選取膠囊底 |
| `nav-selected-ink` | #f1f5f9 | #1e2430 | 選取膠囊文字 |
| `nav-selected-border` | #6b7894 | #ffffff | 選取膠囊框（深色才看得到） |

### 品牌

| Token | 深色 | 淺色 | 用途 |
| --- | --- | --- | --- |
| `brand-violet` | #b79cff | #7c3aed | Logo、登入頁柔光 |
| `brand-magenta` | #d946ef | #a21caf | Logo 漸層中段 |
| `brand-pink` | #ec4899 | #db2777 | Logo 漸層終點 |
| `wordmark-x` | #b034cc | #b034cc | 文字標誌的「X」 |

### 狀態

| 級 | Token | 深色（字 / 底） | 淺色（字 / 底） | 憑證 | 推送 / 確認 |
| --- | --- | --- | --- | --- | --- |
| 1 | `status-valid` | #3fb950 / #238636（徽章白字） | #166534 / #dcfce7 | 有效 | 成功、正常 |
| 2 | `status-soon` | #fcd34d / #3b2308 | #92400e / #fef3c7 | 即將到期 | — |
| 3 | `status-urgent` | #fdba74 / #431407 | #9a3412 / #ffedd5 | 緊急 | 未確認 |
| 4 | `status-expired` | #f9a8d4 / #500724 | #9d174d / #fce7f3 | 已過期 | 已回復 |
| 5 | `status-critical` | #fca5a5 / #450a0a | #991b1b / #fee2e2 | 憑證無效 | 推送失敗、回滾失敗 |
| — | `status-running` | #93c5fd / #172554 | #1e40af / #dbeafe | — | 推送中、檢測中 |
| — | `status-unknown` | #cbd5e1 / #1e293b | #334155 / #f1f5f9 | 未檢測 | 已停用 |

- 深色的有效徽章用 GitHub 綠實心底與白字（`status-valid-on`），外加 `status-valid` 框；其他徽章是深底加淺色字。
- 到期門檻依組織設定（預設 30 / 7 天）。

v1 的 `glass-fill`、`glass-border`、`crumb-border`、`glow-brand` 與 `.crx-glass` 已在 UI v2 WP-2 移除。

## 字體

| 樣式 | 字型 | 大小 / 行高 | 用途 |
| --- | --- | --- | --- |
| `display` | Noto Sans TC 700 | 24 / 32 | 頁面標題 |
| `title` | Noto Sans TC 700 | 18 / 26 | 卡片標題 |
| `subtitle` | Noto Sans TC 600 | 16 / 24 | 對話框標題、拓撲圖節點名稱 |
| `body` | Noto Sans TC 400 | 14 / 22 | 內文、表單、側欄 |
| `caption` | Noto Sans TC 400 | 13 / 18 | 次要說明、KPI 說明、路徑導覽 |
| `button` | Noto Sans TC 600 | 14 / 20 | 按鈕 |
| `table` | Noto Sans TC 400 | 14 / 20 | 表格儲存格 |
| `label` | Noto Sans TC 600 | 13 / 18 | 表頭、欄位標籤、KPI 名稱（不轉大寫） |
| `badge` | Noto Sans TC 600 | 13 / 22 | 狀態徽章 |
| `kpi` | JetBrains Mono 700 | 28 / 34 | KPI 大數字 |
| `code` | JetBrains Mono 400 | 13 / 18 | 指紋、序號、IP、日期、剩餘天數 |
| `wordmark` | Noto Sans TC 700 | 20 / 24 | 文字標誌 |
| `slogan` | Noto Sans TC 400 | 14 / 20 | 登入頁說明 |

- 次要說明、表頭與等寬數據比所在處的內文小 1px；32px 表格列容得下 20px 行高的表格字與 22px 的徽章。
- 每個樣式都以 `--type-<name>-size` / `-line` / `-weight` 提供。字型打包在前端（離線 appliance），不用 CDN。
- 日期一律 `yyyy/mm/dd`，數字欄開啟 `tabular-nums`。

## 間距、圓角、尺寸、效果

- 間距：`space-1` 4 · `space-2` 8 · `space-3` 12 · `space-4` 16 · `space-5` 24 · `space-6` 32 · `page-gutter` 20。
- 圓角：`radius-sm` 6 · `radius-md` 8（按鈕、輸入框）· `radius-overlay` 12（對話框、彈出）· `radius-lg` 16（卡片）· `radius-xl` 20（側欄、頂欄）· `radius-pill`。
- 尺寸：`row-compact` 32 · `row-comfortable` 40 · `control-height` 36 · `sidebar-width` 248 · `sidebar-collapsed-width` 64 · `header-height` 60。
- `shadow-card`：卡片、頂欄、節點。淺色為極淡陰影；深色加一圈 1px `hairline`。
- `glow-focus`：焦點環，不可移除。`elevation-overlay`：對話框、下拉、小地圖。
- 動態：狀態變化 120ms ease-out，彈出 200ms；尊重 `prefers-reduced-motion`。

## 元件

`components/` 下每個元件一份說明：AppShell（側欄、頂欄、版面）、Breadcrumb、Toolbar、Card、KpiTile、DataTable、StatusBadge、Button、TopologyCanvas、GlobalSearch、NotificationBell。樣式在 `components.css`。

## 登入頁

- 水平置中、垂直靠上的白卡（上方距離 `10vh`，介於 32～120px；專案負責人 2026-12-13 指定）（深色為 `bg-100`），`radius-lg`，內距 `space-6`；背景 `bg-000` 加品牌紫柔光（radial-gradient，透明度 ≤ 30%）。
- 由上而下：64px 圓角方塊內的圖形標誌、文字標誌（32px）、`slogan`「憑證派送與檢測平台」、帳號（人像圖示）、密碼（鎖頭圖示、可切換顯示）、主要按鈕「登入」（滿版）、「或」分隔線、次要按鈕「使用單一登入（SSO）」。右上角主題切換。

## 圖示

- 線條圖示 `@vicons/tabler`，1.5px 線寬，全站只用這一套。顏色跟隨文字，狀態圖示跟隨狀態色。不使用 emoji。

## 品牌識別

**文字標誌**：CertRobo**X**，「CertRobo」用 `ink`，「X」用 `wordmark-x`。字樣固定。

| 素材 | 檔案 | 用途 |
| --- | --- | --- |
| 圖形標誌（深色主題） | `docs/ui/assets/certrobox-mark-dark.svg` | 深色主題 |
| 圖形標誌（淺色主題） | `docs/ui/assets/certrobox-mark-light.svg` | 淺色主題 |
| favicon | `docs/ui/assets/certrobox-favicon.svg` | 瀏覽器分頁圖示 |
| 品牌識別稿與點陣檔 | `docs/ui/assets/*.png` | 參考 |

- 頂欄：圖形標誌 32px + 文字標誌 20px + 標語。登入頁：圖形標誌 56px（放在 `bg-200` 圓角方塊上）+ 文字標誌 32px。
- 圖形標誌周圍至少留標誌高度 25% 的空白；最小顯示高度 24px；不可拉伸、加陰影或改色。以 `<img>` 載入 SVG。

## 實作（Vue 3 + Naive UI）

1. 所有顏色、間距、圓角、字級以 CSS 變數提供（由本系統的 tokens 產生到 `frontend/src/styles/tokens.css`），`[data-theme="dark"]` 與 `[data-theme="light"]` 各一組。
2. Naive UI 用 `darkTheme` 與預設主題切換，各給一份 `themeOverrides`：
   - `common.primaryColor*` = `primary` / `primary-hover` / `primary-pressed`；`errorColor` = `danger`；`successColor` / `warningColor` / `infoColor` = 對應狀態色
   - `common.bodyColor` = `bg-000`，`cardColor` / `modalColor` / `popoverColor` / `tableColor` / `inputColor` = `bg-100`，`borderColor` / `dividerColor` = `hairline`
   - `common.textColor1/2/3` = `ink` / `ink-muted` / `ink-faint`；`fontSize` = `body`，`fontSizeSmall` = `table`，`fontSizeTiny` = `code`
   - `common.borderRadius` = `radius-md`，`borderRadiusSmall` = `radius-sm`，`heightMedium` = `control-height`
   - `Card`：`borderRadius` = `radius-lg`、`boxShadow` = `shadow-card`；`Dialog` / `Popover` / `Dropdown`：`radius-overlay`
   - `DataTable`：`thColor` = `bg-100`、`tdColorHover` = `bg-200`、`borderColor` = `hairline`、`borderRadius` = `radius-lg`
   - 可輸入元件（Input、InternalSelection、Checkbox、Radio）：預設 `input-border`、hover `input-border-hover`、focus `accent` 框線加 `glow-focus`
   - `Button`：`textColor*Primary` = `on-primary`；停用用 `primary-disabled` / `on-primary-disabled` 並取消透明度
   - `Menu`（側欄）：項目文字 `sidebar-ink` / `sidebar-muted`，hover `sidebar-hover`，選取 `nav-selected-bg` / `nav-selected-ink`；膠囊形與框線由 CSS 補上
   - `Tabs`：`barColor`、`tabTextColorActiveLine` = `accent`
3. 主題偏好：`system | dark | light`，存在使用者個人設定，未登入時讀 localStorage，預設 `system`。
4. 元件樣式見 `docs/ui/components/*.md` 與 `docs/ui/components.css`。

---

本資料夾就是 CertRoboX 設計規範（Design System v2）的正本，外部沒有另一份（2026-12-13 起，V2-Q5 修訂；v1.3 時正本在外部）。修改設計要先經專案負責人核准，在 PR 中改這裡，並在 `docs/decisions.md` 記錄；改完在前端執行 `npm run tokens`。
