# Git 工作流程

每次都會載入（沒有 paths）。CLAUDE.md 不重複這些內容。

## 分支
- 每個 Milestone 一個分支 `feat/<milestone>`，從最新的 main 開；外部整理文件 04 §3 有記載分支名稱時照用。
- 不直接推 main、不強制推送、不刪除遠端分支、不 rebase 已推送的分支。
- 合併由專案負責人在 GitHub 操作，Claude 不合併 PR。

## Commit
- Conventional Commits：feat / fix / docs / style / refactor / test / chore；破壞性變更加 `!`。說明用繁體中文（台灣用語）。
- 例：`feat(vault): 支援 PFX / P12 匯入與私鑰配對檢查`、`feat(agent)!: 工作協定改為 v2`。
- 大的 Milestone 先拆成小步驟，一步一個 commit。

## PR
- 用 `gh pr create`。repo 只用 Squash and merge，PR 標題就是合併後的 commit，所以**標題必須是 Conventional Commits 格式**。
- PR 說明用繁體中文：修改摘要（與完成時回報給使用者的摘要相同）、手動檢查清單、需要人工審閱的核心程式。
- CI 失敗時用 `gh pr checks`、`gh run view --log-failed` 找原因，在同一分支修正。

## 文件
- 功能、安裝方式或設定有變時，在同一個 PR 更新 README.md 與 docs/。
- 不手動修改 CHANGELOG.md（由 release-please 產生）。
- 不修改 `docs/design.md`（原始設計的匯出副本）。
- 新的實作決策補進 `docs/decisions.md`；進度更新在 `docs/status.md`。

## 換 Milestone
- 換 Milestone 時開新對話。流程用 `/start-milestone`、`/verify-milestone`、`/finish-milestone`。
