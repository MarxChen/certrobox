---
name: finish-milestone
description: 收尾 Milestone：檢查 diff、更新進度文件、確認 commit 範圍，整理 commit 訊息與 PR 說明。只在使用者輸入 /finish-milestone 時執行。
disable-model-invocation: true
argument-hint: "[Milestone，例如 M2]"
---

# 收尾 Milestone：$ARGUMENTS

本 Skill 只整理與提出建議。**commit、push、`gh pr create` 都要等使用者在對話中明確同意後才執行。**

## 1. 檢查變更
- 執行 `git branch --show-current`、`git status`、`git diff --stat main...HEAD`、`git diff main...HEAD`，以及未提交的 `git diff`。
- 列出所有變更檔案，並標出不應納入的：
  - 個人檔案，例如 `docs/ui/certrobox.code-workspace`、`.claude/settings.local.json`。
  - 機密檔與金鑰。
  - `CHANGELOG.md`、`docs/design.md`、`docs/ui/`（除非這次本來就是匯出更新）。
  - 與這個 Milestone 無關的變更。
- 目前在 main 分支時，停止並提醒。

## 2. 確認已驗證
- 確認目前的分支狀態已經跑過 `/verify-milestone` 且全部通過。沒有跑過，或之後又改過程式時，請使用者先執行。

## 3. 更新文件
- 功能、安裝方式或設定有變更時，確認 README.md 與 docs/ 已在同一個分支更新。
- 這個 Milestone 的實作決策是否已補進 `docs/decisions.md`；屬於設計面變更的項目標 ★，並依 D4 分類。
- 更新 `docs/status.md`：未合併前只更新「程式碼是否存在」與分支狀態，「Milestone 驗收」欄不修改，並更新「最後更新」日期。
- 文件需要修改時用 Edit / Write，改完列出差異給使用者看。

## 4. 整理 commit
- 建議 commit 分組；每組列出 `git add` 的明確檔案路徑（不用 `-A`、`.`、`-f`）。
- 每組一個 Conventional Commits 訊息，說明用繁體中文，結尾加上系統指定的 attribution。

## 5. 整理 PR
- PR 標題：Conventional Commits 格式（squash 合併後就是 commit 標題）。
- PR 說明（繁體中文）：
  - 修改摘要；
  - 測試結果；
  - 手動檢查清單；
  - 需要人工審閱的核心程式（vault、權限與租戶過濾、回滾）；
  - 相關的待確認事項；
  - 結尾加上系統指定的 attribution。

## 6. 停止
把上面的內容交給使用者確認。使用者明確同意後，才依序 commit、push（只推 `feat/` 分支）、`gh pr create`。不合併 PR。
