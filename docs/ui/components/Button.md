# Button

四種按鈕：主要（primary）、次要（secondary）、文字（ghost）、危險（danger），高度一律 `control-height`（32px）。

- **主要**：`primary` 底、`on-primary` 字，底部 2px `brand-pink` 內光，是全站唯一帶品牌漸層暗示的按鈕。一個畫面最多一顆，例如「立即推送」「匯入憑證」。
- **次要**：`bg-200` 底、`glass-border` 邊，用於「重新檢測」「匯出」等。
- **文字**：透明底、`brand-violet` 字，用於表格內「查看」「詳細」。
- **危險**：`status-critical` 字與邊，hover 才出現 `status-critical-bg` 底。刪除、撤銷、停用一律用它，且必須搭配確認對話框。
- 焦點：`:focus-visible` 顯示 `glow-focus`，不可移除。
- Naive UI 對應：主要 `type="primary"`、次要 `secondary`、文字 `text` 或 `quaternary`、危險 `type="error" ghost`。
