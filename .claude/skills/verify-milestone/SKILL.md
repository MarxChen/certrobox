---
name: verify-milestone
description: 檢查目前分支：執行適用的測試、Lint、型別檢查，並做安全檢查與驗收條件對照，輸出結果表。
disable-model-invocation: true
argument-hint: "[Milestone，例如 M2；省略時依分支判斷]"
---

# 驗證 Milestone：$ARGUMENTS

本 Skill 只執行檢查並回報，不修正程式、不 commit。發現問題時列出來，由使用者決定是否修正。

## 1. 判斷範圍
- 先執行 `git fetch origin`，再執行 `git branch --show-current`、`git status`、`git diff --stat origin/main...HEAD`。
  - 一律與 `origin/main` 比較，不用本機的 `main`（本機 main 可能過期，結果會不準）。
  - `git fetch` 失敗（例如沒有網路）時，改用本機 `main`，並在結果表註明比較基準可能過期。
- 依變更的目錄決定要跑哪些檢查：backend、frontend、deploy、docs。
- Milestone 沒有給參數時，依分支名稱判斷；判斷不出來就詢問。

## 2. 自動檢查
依範圍執行，每一項都照實記錄結果；失敗時附上相關輸出：

- 後端（在 `backend/`）：`uv run ruff check .`、`uv run ruff format --check .`、`uv run mypy app`、`uv run pytest -m "not lab"`
- 前端（在 `frontend/`）：`npm run lint`、`npm run typecheck`、`npm run test`、`npm run build`
- deploy 有變更時：`docker compose -f deploy/docker-compose.yml --env-file deploy/.env.example config -q`

指令要照上面的寫法執行：不加 `--fix` 之類會修改檔案的選項，也不改用其他寫法。

**實驗室測試一律不由本 Skill 執行。**
- 依據：`backend/pyproject.toml` 的 `[tool.pytest.ini_options]` 只有 `addopts = "-ra"`，沒有登記 `lab` marker，也沒有排除它（2026-12-02 檢查）。所以光跑 `uv run pytest` 不會排除實驗室測試，一定要加 `-m "not lab"`。
- 因為 `lab` marker 尚未登記，pytest 會出現 `PytestUnknownMarkWarning`。這是已知問題，不算本次檢查失敗，但要在結果中註記。根本解法是在 `[tool.pytest.ini_options]` 的 `markers` 登記 `lab`，這屬於另外的小任務，本 Skill 不處理。
- `@pytest.mark.lab` 的測試只有在使用者明確要求時，才由使用者手動執行。
- pytest 設定之後若登記 `lab` marker 或改成預設排除 `lab`，要同時更新這裡與 CLAUDE.md 的常用指令。

## 3. 安全檢查（看 `git diff origin/main...HEAD`）
- 沒有機密檔、金鑰、密碼、token 進入 diff。
- 新的資料查詢都經 tenant / site 過濾，並有跨租戶讀不到的測試。
- 新動作的成功與失敗都寫稽核；稽核、log、例外訊息不含機密。
- 對外連線只連到實驗室設備：
  - 從 diff 找出所有新增的連線目標，包括寫死的 IP、主機名稱、URL，以及 HTTP client、socket、SSH 等呼叫，逐一列出。
  - 對照 CLAUDE.md 或 `.claude/rules/` 中記載的實驗室網段或設定檔，確認每個目標都在範圍內。
  - 目前若沒有任何文件記載實驗室網段，不可自行假設。這一項標為「未執行」，列出找到的連線目標，並請專案負責人提供實驗室網段或指出設定檔位置。
  - 注意：`10.77.77.0/24` 是 Docker 內部網段（開發指引 v2），不是實驗室設備網段。
- api 沒有直接對外連線。
- 沒有 jt-ipam 的程式碼。
- 沒有修改 `docs/design.md`、`CHANGELOG.md`、`docs/ui/`（匯出副本）。
- 按鈕符合現行 `pages.spec.ts` 的檢查（D5 的過渡期，見 `.claude/rules/frontend.md`）。
- 新的 Connector 有四種模擬情境的測試（見 `.claude/rules/connectors.md`）。
- 新的路徑、文件中的 Planned 標記與實際狀態一致。

## 4. 驗收對照
- 從 `/start-milestone` 的計畫或外部整理文件 04 §3 取出完成判準。
- 每一條對到證據：測試名稱、指令輸出，或需要人工操作的檢查。
- 需要專案負責人實際操作的項目列成清單。

## 5. 輸出（繁體中文）
一張結果表，開頭註明檢查時的 commit（`git rev-parse --short HEAD`）、比較基準（`origin/main` 的 commit）與是否有未提交的變更。每一項標為通過、失敗或未執行（附原因），然後列出待處理的問題與手動檢查清單。

這張表可以直接提供給 `/finish-milestone` 作為驗證依據。
