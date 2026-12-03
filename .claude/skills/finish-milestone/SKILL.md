---
name: finish-milestone
description: 收尾 Milestone：檢查 diff、確認驗證結果、更新進度文件，整理 commit 分組、commit 訊息與 PR 說明。
disable-model-invocation: true
argument-hint: "[Milestone，例如 M2]"
---

# 收尾 Milestone：$ARGUMENTS

本 Skill 會檢查變更、更新文件，並整理 commit 與 PR 的內容。

- **可以直接做**：用 Edit / Write 修改文件（第 3 節），改完列出差異給使用者看。
- **要等使用者在對話中明確同意後才執行**：`git add` 與 commit 一次確認；push 與 `gh pr create` 另外一次確認（第 6 節）。
- **不執行**：合併 PR；非 WP 的 repo 修改的任何 Git 寫入（改為列出指令交給使用者）。

## 1. 檢查變更
- 先執行 `git fetch origin`，再執行 `git branch --show-current`、`git status`、`git diff --stat origin/main...HEAD`、`git diff origin/main...HEAD`，以及未提交的 `git diff`。
  - 一律與 `origin/main` 比較，不用本機的 `main`。
  - `git fetch` 失敗時，改用本機 `main`，並提醒比較基準可能過期。
- 列出所有變更檔案，並標出不應納入的：
  - 個人檔案，例如 `docs/ui/certrobox.code-workspace`、`.claude/settings.local.json`。
  - 機密檔與金鑰。
  - `CHANGELOG.md`、`docs/design.md`、`docs/ui/`（除非這次本來就是匯出更新）。
  - 與這個 Milestone 無關的變更。
- 目前在 main 分支時，停止並提醒。

## 2. 確認已驗證
Claude 無法得知之前的工作階段是否跑過 `/verify-milestone`，因此用下列其中一種方式確認：

- **使用者提供 verify 結果表**：表上的 commit（`git rev-parse --short HEAD`）必須與目前一致，而且沒有未提交的變更；否則視為過期。
- **直接重跑**：沒有結果表或已過期時，依 `/verify-milestone` 第 1、2 節的範圍與指令重跑自動檢查（同樣不執行 `lab` 測試，不加會修改檔案的選項），並做第 3 節的安全檢查。

任何一項失敗或「未執行」時，列出來並停止，由使用者決定先修正或明確接受後繼續。

## 3. 更新文件
- 功能、安裝方式或設定有變更時，確認 README.md 與 docs/ 已在同一個分支更新。
- 這個 Milestone 的實作決策是否已補進 `docs/decisions.md`；屬於設計面變更的項目標 ★，並依 D4 分類。
- 更新 `docs/status.md`：未合併前只更新「程式碼是否存在」與分支狀態，「Milestone 驗收」欄不修改，並更新「最後更新」日期。
- 文件需要修改時直接用 Edit / Write 修改，改完列出差異給使用者看。這些修改先不 commit，併入第 4 節的 commit 分組。

## 4. 整理 commit
- 建議 commit 分組；每組列出 `git add` 的明確檔案路徑（不用 `-A`、`.`、`-f`）。
- 每組一個 Conventional Commits 訊息，說明用繁體中文，結尾加上系統指定的 attribution。

## 5. 整理 PR
- PR 標題：Conventional Commits 格式（squash 合併後就是 commit 標題）。
- PR 說明（繁體中文）：
  - 修改摘要；
  - 測試結果（附第 2 節的結果表與對應的 commit）；
  - 手動檢查清單；
  - 需要人工審閱的核心程式（vault、權限與租戶過濾、回滾）；
  - 相關的待確認事項；
  - 結尾加上系統指定的 attribution。

## 6. 停止
把上面的內容交給使用者確認，依 `.claude/rules/git-workflow.md` 分兩次確認，每次只執行該次同意的範圍：

1. **commit**：使用者同意第 4 節的分組後，才依組 `git add <明確路徑>`、`git commit`。分組或訊息有改動時，重新列出再確認。
2. **push 與開 PR**：commit 完成後，列出要推的分支、commit 清單（`git log --oneline origin/main..HEAD`）與 PR 標題、說明，**另外**取得使用者同意後，才 `git push -u origin <branch>`（只推 `feat/` 分支）與 `gh pr create`。共用設定把這兩個指令設為 ask，Claude Code 還會再詢問一次。
3. 不合併 PR；合併由使用者在 GitHub 操作。

非 WP 的 repo 修改（規範、文件同步、M1 修正等）：不執行上面任何 Git 寫入，改為列出完整指令（含 `git add` 的明確路徑、commit 訊息、push 與 PR 說明）交給使用者執行。
