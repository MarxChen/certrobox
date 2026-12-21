---
paths:
  - "frontend/**"
  - "docs/ui/**"
---

# 前端規則

讀寫 `frontend/` 或 `docs/ui/` 時載入。

## 文字與規範來源
- UI 文字只放 `src/i18n/locales/`（`zh-TW.ts` 為預設，另有 `en.ts`），不得把文字寫死在元件裡。
- `docs/ui/` 是 Design System v2（2026-12-12 核准）的正本（2026-12-13 起，V2-Q5 修訂；外部沒有另一份）。修改要先經專案負責人核准（WP 計畫或對話中明確同意），在 PR 中改，並在 `docs/decisions.md` 記錄。它更新後執行 `npm run tokens`，並 commit 產生的 `src/styles/tokens.css`、`src/theme/tokens.ts`、`src/styles/components.css`。
- 不要自行補寫 DS 沒有的規格；DS 內部不一致的地方先問。v2 的範圍、決定與 WP 拆分見 `docs/decisions.md`「UI v2：Design System v2 改版」。
- v1 的退場 token（`glass-fill`、`glass-border`、`crumb-border`、`glow-brand`）與 `.crx-glass` 已在 UI v2 WP-2 移除，不要再加回來。

## 按鈕（治理決策 D5）
- DS（`docs/ui/components/Button.md`）的四種按鈕依情境使用：
  - 主要：`type="primary"`，一個畫面最多一顆。
  - 次要：用於「重新檢測」「匯出」。
  - 文字：用於表格內「查看」「詳細」。
  - 危險：用於刪除、撤銷、停用，必須搭配確認對話框。
- `ActionButton` 依 DS 情境使用，不再強制所有按鈕都有外框。
- 表格內按鈕：`tableButton()`（`src/components/tableButton.ts`），tiny 外框；一般操作 `ink`、危險操作 `danger`（DS v2 `Button.md`，UI v2 W3-Q3）。`ActionButton` 預設 accent，`tone="ink"` 為灰黑；`danger` 一律用 `danger` token。
- 版面（UI v2 WP-3 與後續修正）：頁面標題與頁面動作用 `src/components/PageHeader.vue`；明細頁與區塊卡片用 `n-card` 的 `#header` 放 `src/components/CardHeader.vue`。兩者都是「標題 → 按鈕」同一列，標題欄位寬度由 `app.css` 的 `--crx-action-start` 決定，所以每頁、每張卡片的第一顆按鈕起點相同。「欄位」按鈕放 `.crx-table-tools`（表格左上方）。頁面表單的送出按鈕靠左；對話框底部按鈕維持靠右。寬螢幕上內容區的篩選、分頁（`app.css` 已讓 `NDataTable` 的分頁列靠左）與畫板控制也一律從左側開始，不放在最右邊或右下角（DS 設計原則 4，2026-12-21）。不要用 `#header-extra` 把按鈕放在卡片右上角（對話框內嵌卡片除外）。間距用 `var(--space-*)`，不寫死 px。
- 確認對話框一律用 `src/composables/useConfirmDialog.ts`，不直接呼叫 `useDialog()`。
- **過渡期**：`src/views/pages.spec.ts` 的按鈕檢查仍是 2026-11-29 的「除主要按鈕外一律外框」規則，外框例外的白名單 `BUTTON_EXCEPTIONS` 只有頂欄四個圖示按鈕（側欄收合、主題切換、通知鈴、使用者選單；通知鈴依 UI v2 W5-Q6 加入）。在另案修改之前，新增 secondary / text / quaternary 按鈕會讓測試失敗；需要時先提出，不要自行修改測試或白名單。

## 共用做法
- 畫面上的權限判斷用 `src/auth/permissions.ts`，不複製角色權限表；畫面隱藏只是方便，權限一律由後端檢查。
- 圖示只用 `@vicons/tabler`。字型由 `@fontsource` 打包，不連外部 CDN（正式環境離線）。
- 每個表格都要有 `tableKey`（共用欄位設定）；非頂層路由要有路徑導覽用的 `meta.parent` / `meta.title`。
- 路徑導覽（Q-23）與側欄選取標示（Q-20）依 DS v2（`Breadcrumb.md`、`AppShell.md`），D6 已由「UI v2」取代。

## 測試
- Vitest + happy-dom。不引入 `@vue/test-utils`（其相依套件有已知弱點），流程邏輯抽成 composable 測試。
- 不用無頭瀏覽器；畫面由專案負責人手動驗證，PR 說明要附手動檢查清單。
