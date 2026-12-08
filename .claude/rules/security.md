# 安全規則

每次都會載入（沒有 paths）。CLAUDE.md 不重複這些內容。

## 機密檔案
- 不讀、不印出、不建立、不修改：`.env`、`deploy/.env`、`deploy/secrets/**`、`lab/inventory.yaml`、`lab/idp/.env`、任何 `*.key` / `*.p12` / `*.pfx`，以及其他私鑰、設備密碼、API token。
- 需要確認環境變數名稱或設定格式時，只能讀取 `deploy/.env.example`、`lab/idp/.env.example`；不得讀取對應的 `.env`。
- 不得使用 Bash 間接讀取機密檔案，例如 `cat`、`head`、`tail`、`sed`、`docker compose config`（未加 `-q`）、`docker exec … env`。`grep`、`rg`、`git grep` 依照下方「搜尋檔案內容」規則執行，每次都必須經使用者確認；不得搜尋 `.env`、`deploy/secrets/`、`lab/` 或其他機密位置。
- `.claude/settings.json` 的 deny 只是第一道防線，Bash 指令的比對擋不住萬用字元與遞迴搜尋；不要找繞過的寫法。
- 使用者若在對話中貼出密碼或私鑰，不要轉寫進任何檔案、commit 或 PR。

## 搜尋檔案內容
- VS Code Remote 環境沒有內建的 Grep 工具，可以用 Bash 的 `grep`、`rg`、`git grep` 搜尋。共用設定把這三個指令設為 ask，每次執行前都要經使用者確認。
- 指定明確的目錄，例如 `backend/`、`frontend/`、`docs/`。
- 不從 repo 根目錄或 `.` 做遞迴搜尋；不用 `--hidden`、`--no-ignore` 搜尋整個 repo。
- 不搜尋 `lab/`、`deploy/secrets/`、`.env` 與其他放機密的位置。
- ask 是人工確認，不是作業系統層級的隔離：確認前請看清楚搜尋範圍。

## Git
- 不 commit 金鑰、憑證私鑰、密碼。`git add` 一律列出明確路徑，不用 `-A`、`.`、`-f`。
- 不用 `--no-verify` 跳過 pre-commit（gitleaks）。

## 程式
- 私鑰與機密只經 `app/vault` 加解密。log、例外訊息、稽核 `details` 不得含私鑰、密碼、token、TOTP。稽核會依鍵名遮蔽，鍵名的注意事項見 `docs/decisions.md` 的 M1d 章節。
- 多租戶：後端每個查詢都經 `Principal.tenant_filter()` / `site_filter()`（`backend/app/auth/principal.py`）過濾。範圍外的物件回 404（與不存在相同）。新查詢要附跨租戶讀不到的測試。
- 只對實驗室設備發出推送或寫入，不連正式環境，也不用正式環境的帳密開發。
- 實驗室網段（專案負責人 2026-12-08 提供）：`10.16.0.0/24`、`172.16.0.0/24`。推送、寫入與設備連線的目標都必須在這兩段內。檢測（M3）連到使用者輸入的站台與公開清單，是唯讀的 TLS 握手與下載，不受此限，但仍經 `app/egress` 的位址過濾。
- 不從 jt-ipam（AGPL-3.0-or-later）複製或改寫程式碼，也不把它的程式片段貼進對話或檔案；只參考設計，自行實作。
- 修改核心程式（vault、權限與租戶過濾、回滾邏輯）時，在 PR 說明標出來，供人工審閱。
