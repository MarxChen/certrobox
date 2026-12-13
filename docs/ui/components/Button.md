# Button

四種按鈕：主要、次要、文字、危險（治理決策 D5）。工具列與表單的按鈕高度是 `control-height`（36px），文字用 `button` 樣式（14px、600），可帶左側圖示（16px）。

- **主要**：`primary` 實心底（indigo #4f46e5）、`on-primary` 白字。一個區塊最多一顆，例如「新增憑證」「推送」「重新推送」「登入」。
  - 三種狀態的白字對比：`primary` 6.3:1、`primary-hover` 7.9:1、`primary-pressed` 9.9:1。
  - 停用：實心 `primary-disabled` 底與 `on-primary-disabled` 字（深色 6.1:1、淺色 6.2:1），不用透明度淡化。
- **次要**：`bg-100` 底、`input-border` 框、`ink` 字，hover 時框改 `input-border-hover`、底改 `bg-200`。用於「下載」「檢測」「匯出」「欄位」「查看憑證拓撲圖」。
- **文字**：透明底、`accent` 字，用於卡片標題列的輔助動作。
- **危險**：`bg-100` 底、`danger` 字與框，hover 出現 `status-critical-bg` 底。刪除、撤銷、停用一律用它，且必須搭配確認對話框（`useConfirmDialog`）。
- **表格內按鈕**：tiny（24px 高）外框，一般操作 `ink`，危險操作 `danger`（`tableButton()`）。不撐高 32px 的列。
- 焦點：`:focus-visible` 顯示 `glow-focus`，不可移除。
- **位置**：頁面與卡片的動作按鈕放在標題同一列、標題後面，起點固定（見 Toolbar）；頁面表單的送出按鈕靠左；對話框底部的「取消／確定」靠右。
- Naive UI 對應：主要 `type="primary"`；次要用預設按鈕（外框）；文字 `text`；危險 `type="error" ghost`。主要按鈕的 `textColor*Primary` 以 themeOverrides 設為 `on-primary`。
