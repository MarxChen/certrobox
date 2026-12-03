# Git 工作流程

每次都會載入（沒有 paths）。CLAUDE.md 不重複這些內容。

## 由誰執行（M2-Q16，2026-12-03；見 `docs/decisions.md`「Git 角色」）
- **WP／Milestone 的工作**：開分支、`git add`、commit、push `feat/*`、`gh pr create` 可以由 Claude 執行，但每一步都要先在對話中取得專案負責人明確同意，而且只做該次同意的範圍：
  1. 分支名稱與 PR 範圍：在該 WP 的授權（AUTH-WP-n）或 `/start-milestone` 計畫核准時確認。
  2. commit：列出分組（每組明確的檔案路徑）與 commit 訊息，同意後才 `git add`、`git commit`。
  3. push 與開 PR：commit 完成後**另外**取得同意，才 `git push -u origin <branch>` 與 `gh pr create`。之前的同意不延用到後面的 push 或 PR。
- **非 WP／Milestone 的 repo 修改**（規範同步、文件同步、M1 修正等）：Claude 只準備修改內容、patch 與指令，所有 Git 寫入由專案負責人執行，直到專案負責人另外指示。
- **合併**：一律由專案負責人在 GitHub 操作，Claude 不合併 PR。
- 共用設定把 `git push`、`gh pr create` 設為 ask，會蓋過個人設定的 allow；這是第二道防線，不取代對話中的同意。

## 分支
- 每個 Milestone 一個分支 `feat/<milestone>`；Milestone 拆成 WP 時，分支名稱依該 WP 授權時確認的名稱。從最新的 main 開；外部整理文件 04 §3 有記載分支名稱時照用。
- 只推 `feat/*`。不直接推 main、不強制推送、不刪除遠端分支、不 rebase 已推送的分支。

## Commit
- `git add` 一律列出明確路徑，不用 `.`、`-A`、`--all`、`-f`。
- Conventional Commits：feat / fix / docs / style / refactor / test / chore；破壞性變更加 `!`。說明用繁體中文（台灣用語）。
- 例：`feat(vault): 支援 PFX / P12 匯入與私鑰配對檢查`、`feat(agent)!: 工作協定改為 v2`。
- 大的 Milestone 先拆成小步驟，一步一個 commit。

## PR
- 經上面「由誰執行」的同意後，用 `gh pr create`。repo 只用 Squash and merge，PR 標題就是合併後的 commit，所以**標題必須是 Conventional Commits 格式**。
- PR 說明用繁體中文：修改摘要（與完成時回報給使用者的摘要相同）、手動檢查清單、需要人工審閱的核心程式。
- CI 失敗時用 `gh pr checks`、`gh run view --log-failed` 找原因，在同一分支修正；修正後的 commit 與 push 同樣要先取得同意。

## 文件
- 功能、安裝方式或設定有變時，在同一個 PR 更新 README.md 與 docs/。
- 不手動修改 CHANGELOG.md（由 release-please 產生）。
- 不修改 `docs/design.md`（原始設計的匯出副本）。
- 新的實作決策補進 `docs/decisions.md`；進度更新在 `docs/status.md`。

## 換 Milestone
- 換 Milestone 時開新對話。流程用 `/start-milestone`、`/verify-milestone`、`/finish-milestone`。
