---
paths:
  - "backend/**"
---

# 後端規則

讀寫 `backend/` 時載入。Connector、crx-agent、TLS Probe 的規則另見 `connectors.md`，這裡不重複。

## 環境
- uv 管理、Python 3.13；SQLAlchemy 2 async + asyncpg。
- 檢查指令見 CLAUDE.md「常用指令」；CI 另跑 `uv run ruff format --check .`，提交前要通過。

## 資料庫與 Alembic
- 已合併到 main 的 migration 不修改，改用新的 revision。Claude 不執行 `alembic downgrade`。
- 列舉欄位用 VARCHAR + CHECK，不用 PostgreSQL 原生 enum；主鍵用 `uuidv7()`。
- `audit_log` 的 tenant、site、使用者欄位不設外鍵（紀錄要比物件活得久）。

## 既有的共用機制（必須沿用，不另寫一套）
- 稽核：`Auditor.action()`（`app/audit/auditor.py`）。成功時與業務變更在同一個交易寫入；失敗時用獨立交易寫失敗紀錄。
- 租戶過濾：`Principal.tenant_filter()` / `site_filter()`（`app/auth/principal.py`）。
- 角色指派範圍：`validate_assignment_scope()`（`app/auth/rbac.py`）。權限對照表只在 `rbac.py`。
- Cookie：只經 `CookiePolicy`（`app/auth/cookies.py`）設定與清除。
- 來源 IP：只經 `app/auth/client_ip.py` 判定。
- 對外 HTTP（IdP 等）：只經 `app/egress`，由 worker 執行；api 不直接對外連線。

## 測試
- 沿用 `tests/conftest.py` 的測試資料庫機制：以 Docker SDK 啟動 postgres、只綁 127.0.0.1、不掛 docker.sock、不用 testcontainers。
- 測試不連外部網路或外部 IdP，外部回應用模擬資料。
- 權限與租戶相關的變更，要同時測成功、權限不足（403）、範圍外（404）與稽核紀錄。
