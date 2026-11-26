# Button

四種按鈕：主要（primary）、次要（secondary）、文字（ghost）、危險（danger），高度一律 `control-height`（32px），文字用 `button` 樣式（14px、600）。

- **主要**：`primary` 底、`on-primary` 字（白色 #ffffff，深淺主題都一樣），底部 2px `brand-pink` 內光，是全站唯一帶品牌漸層暗示的按鈕。一個畫面最多一顆，例如「立即推送」「匯入憑證」。
  - 三種狀態的白字對比都至少 4.5:1：`primary` 5.7:1；`primary-hover` 深色 5.1:1、淺色 7.1:1；`primary-pressed` 深色 7.1:1、淺色 9.0:1。
  - 停用：改用實心 `primary-disabled` 底與 `on-primary-disabled` 字（深色 7.9:1、淺色 6.8:1），不用透明度淡化，仍看得出按鈕上的字，但一眼可知不能按。
- **次要**：`bg-200` 底、`glass-border` 邊，用於「重新檢測」「匯出」等。
- **文字**：透明底、`brand-violet` 字，用於表格內「查看」「詳細」。
- **危險**：`status-critical` 字與邊，hover 才出現 `status-critical-bg` 底。刪除、撤銷、停用一律用它，且必須搭配確認對話框。
- 焦點：`:focus-visible` 顯示 `glow-focus`，不可移除。
- 表格內的按鈕用最小尺寸（22px 高），不撐高 32px 的列。
- Naive UI 對應：主要 `type="primary"`、次要 `secondary`、文字 `text` 或 `quaternary`、危險 `type="error" ghost`。Naive UI 深色主題的主要按鈕預設是黑字，必須以 themeOverrides 把 `textColorPrimary`、`textColorHoverPrimary`、`textColorPressedPrimary`、`textColorFocusPrimary` 設為 `on-primary`。
