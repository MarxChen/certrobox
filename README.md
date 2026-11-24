# CertRoboX

憑證派送與檢測平台：集中保管憑證，推送到設備、連線確認，失敗自動換回；另附線上站台與憑證檔檢測工具。

> 目前為 **M0 專案骨架**：只有可建置、可測試、可用 Docker Compose 啟動的空殼，尚無業務功能。
> 完整設計見 [docs/design.md](docs/design.md)，實作決策見 [docs/decisions.md](docs/decisions.md)。

## 架構概要

| 元件 | 技術 | 說明 |
| --- | --- | --- |
| Web UI | Vue 3 + TypeScript + Vite + Naive UI + Pinia + vue-i18n | 編譯後打包在 nginx 映像內 |
| API | FastAPI + SQLAlchemy 2 (async) + asyncpg + Alembic | 不直接連設備 |
| Worker | arq（Valkey 佇列） | 推送、確認、檢測、通知；全合一模式時 crx-agent 內建於此 |
| Scheduler | APScheduler | 只跑一份，負責排定週期工作 |
| 資料庫 / 佇列 | PostgreSQL 18 / Valkey 9 | 只在 crx_internal 網路 |
| Reverse Proxy | nginx | TLS、前端靜態檔、轉發 API |

## 目錄結構

```
backend/    FastAPI、worker、scheduler、Alembic（uv 專案，Python 3.13）
frontend/   Vue 3 前端
deploy/     docker-compose.yml、.env.example、nginx 映像
docs/       設計文件與決策紀錄
lab/        實驗室設備清單（inventory.yaml 不進版控）
```

## 需求

- [uv](https://docs.astral.sh/uv/)（會自動安裝 Python 3.13）
- Node.js 24 以上（版本見 `frontend/.nvmrc`）
- Docker Engine 與 Docker Compose v2

## 開發環境快速開始

```bash
cp deploy/.env.example deploy/.env
# 編輯 deploy/.env：至少把 POSTGRES_PASSWORD 改成隨機值
docker compose -f deploy/docker-compose.yml up -d --build
```

開啟 <https://127.0.0.1:8443>。首次啟動 nginx 會自動產生開發用自簽憑證，瀏覽器會出現警告。API 健康檢查：`curl -k https://127.0.0.1:8443/health`。

停止並清除資料：`docker compose -f deploy/docker-compose.yml down -v`

開發環境的 nginx 只綁 `127.0.0.1:8443`。Docker 發布的埠會繞過 UFW，所以不要改成 `0.0.0.0`。

## 後端

```bash
cd backend
uv sync                                   # 安裝相依套件
uv run pytest                             # 測試
uv run ruff check . && uv run mypy app    # 靜態檢查
uv run ruff format .                      # 格式化
uv run uvicorn app.main:app --reload      # 本機啟動 API（http://127.0.0.1:8000）
```

設定一律從環境變數讀取（前綴 `CRX_`，例如 `CRX_DB_HOST`、`CRX_DB_PASSWORD`、`CRX_VALKEY_HOST`），見 `backend/app/core/config.py`。

資料庫遷移：`uv run alembic revision --autogenerate -m "..."` 建立，`uv run alembic upgrade head` 套用。Compose 啟動時由一次性的 `migrate` 容器自動套用。

## 前端

```bash
cd frontend
npm ci
npm run dev      # http://127.0.0.1:5173，/api 與 /health 代理到 127.0.0.1:8000
npm run lint
npm run build
```

UI 文字一律放在 `src/i18n/locales/`，預設繁體中文。

## Docker 網路

網段只從 `deploy/.env` 讀取，Compose 內沒有預設值；預設整體使用 `10.77.77.0/24`。

| 網路 | 變數 | 預設網段 | 成員 |
| --- | --- | --- | --- |
| docker0 | —（由 Docker daemon 設定） | 10.77.77.0/27 | 不使用 |
| crx_ingress | `CRX_INGRESS_SUBNET` | 10.77.77.32/27 | nginx、api |
| crx_internal（internal，無法對外） | `CRX_INTERNAL_SUBNET` | 10.77.77.64/27 | api、worker、scheduler、migrate、postgres、valkey |
| crx_egress | `CRX_EGRESS_SUBNET` | 10.77.77.96/27 | worker |
| 保留 | — | 10.77.77.128/25 | 日後擴充 |

所有容器都不掛 `docker.sock`；日後的 Docker 操作只經主機上的 crx-docker。

## pre-commit

```bash
uvx pre-commit install
uvx pre-commit run --all-files
```

包含 ruff（check、format）與 gitleaks。

## CI 與版本發布

- `.github/workflows/ci.yml`：後端 ruff / mypy / pytest、前端 lint / build、Compose 設定驗證、gitleaks。
- `.github/workflows/release-please.yml`：合併到 main 後由 release-please 依 Conventional Commits 開 Release PR，產生 `CHANGELOG.md` 並更新版本號。請勿手動修改 `CHANGELOG.md`。
- release-please 需要在 repo Settings → Actions → General 勾選「Allow GitHub Actions to create and approve pull requests」。

## 貢獻規範

- 每個里程碑開 `feat/<里程碑>` 分支，經 PR 合併，不直接推 main。
- Commit 與 PR 標題採 Conventional Commits，說明用繁體中文。
- 不 commit `.env`、`lab/inventory.yaml`、任何金鑰、憑證私鑰或密碼。
