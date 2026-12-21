# AppShell（側欄、頂欄、版面）

## 版面

- 頁面四周外距 `page-gutter`（20px）。左邊是浮動側欄，右邊上方是浮動頂欄，下方是內容區；三者之間也是 20px。
- 頁面底色 `bg-000`；側欄與頂欄 sticky，內容區由整頁捲動。
- 內容區由上而下：路徑導覽 → 頁面標題（`display`）→ 工具列（靠左）→ KPI 卡（有的話）→ 主要卡片或表格。
- 窄螢幕（≤ 640px）：側欄預設收合成圖示列，工具列換行。

## 側欄

- `sidebar-bg` 深色底（兩個主題都是），`radius-xl`（20px），寬 `sidebar-width`（248px），收合 `sidebar-collapsed-width`（64px）只顯示圖示，群組以浮出選單顯示子項。
- 頂端：「功能導覽」分組標題（`sidebar-muted`）。品牌只在頂欄出現一次，側欄不重複放 Logo；版本標籤 `crx-nav__version` 放在側欄底部。
- 主項目：40px 高、圖示 20px + `body` 文字、`sidebar-ink`；hover `sidebar-hover`。
- 群組：右側箭頭表示可展開；子項目縮排、34px 高、`sidebar-muted`。**只有群組顯示箭頭。**
- 選取項目：膠囊（`radius-pill`），淺色主題白底（`nav-selected-bg`）加深色字（`nav-selected-ink`）；深色主題略亮的深底加 1px `nav-selected-border` 框。取代 v1 的「[ ]」與樹狀分支線。
- 選單（依核准的 V2-Q1 新增「憑證拓撲圖」）：首頁、憑證、憑證拓撲圖、推送（推送目標、推送紀錄）、檢測（新檢測、檢測紀錄、更換政策、信任庫）、組織與 Site、使用者（使用者、外部帳號來源、密碼規則）、稽核 Log、系統設定、我的帳號。仍依權限隱藏。
- 底部（`crx-nav__foot`）：
  - 派送節點：全合一模式顯示灰點 + 「派送節點：內建 · 1」，不寫「已連線」、不用綠點，因為目前沒有檢查 agent 是否在線（V2-Q7、W2-Q2）。M5 模式 B 有心跳後，改為綠點／紅點 + 「已連線 x / y」。
  - 捷徑按鈕：列表與一般頁面顯示「快速匯入憑證」（需 `cert.write`），憑證明細頁顯示「返回憑證清冊」。
  - 版本標籤：建置時的版本號（release-please）。

## 頂欄

- `bg-100`、`radius-xl`、`shadow-card`、高 `header-height`（60px）。
- 左：側欄收合鈕、圖形標誌（32px）+ 文字標誌 CertRobo**X** + 標語「憑證派送與檢測平台」（`caption`、`ink-muted`，頂欄窄時隱藏，見下；W2-Q1 維持原標語）。
- 右：全域搜尋框（膠囊、`bg-200` 底，見 GlobalSearch）、主題切換、通知鈴（見 NotificationBell）、使用者選單（`crx-avatar` 首字頭像 + 名稱 + 箭頭）。
- 頂欄寬度不夠時依序讓位（依頂欄本身的寬度判斷，不是視窗寬度：側欄展開時頂欄比視窗窄很多；2026-12-14 修訂）：
  - ≤ 920px：隱藏標語（標語一律單行，不換行）。
  - ≤ 780px：全域搜尋縮成小膠囊（見 GlobalSearch）。
  - ≤ 600px：使用者選單只留頭像；只留圖形標誌，不顯示文字標誌。
  - ≤ 340px：右側按鈕間距縮為 `space-1`，使用者選單不顯示箭頭。
- 頂欄的圖示按鈕維持「quaternary + tooltip」例外（SiderToggle、ThemeSwitcher、AppUserMenu，再加 NotificationBell）。
