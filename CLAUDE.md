# CertRoboX
憑證派送與檢測平台：集中保管憑證，推送到設備、連線確認，失敗自動換回。
功能參考 jt-ipam 的憑證派送模組，但自行實作，不複製其程式碼（AGPL-3.0-or-later）。

## 技術棧
Python 3.13 (uv) / FastAPI / SQLAlchemy 2 async + asyncpg / Alembic / PostgreSQL 18 / Valkey 9 + arq
Vue 3 + TypeScript + Vite + Naive UI + Pinia / Docker Compose / nginx

## 文件權威順序（治理決策 D4）
1. 原始設計 v5 是系統設計基準。
2. 專案負責人正式核准的決策（`docs/decisions.md`，含「治理決策（2026-12-02）」D1～D8）在其適用範圍內優先。
3. 未核准或互相矛盾的事項：暫停相關實作並提出確認，不自行決定。
4. Repository 現況不等於正式規格。

- `docs/design.md` 是原始設計的匯出副本（目前為 v4），不得修改。
- UI 的正式規範是 Design System v2（2026-12-12 核准，取代 v1.3），`docs/ui/` 就是它的正本（2026-12-13 起，V2-Q5 修訂），外部沒有另一份。修改要先經專案負責人核准，在 PR 中改。
- 外部整理文件 00～04 與原始設計 v5 不在 repo 內；有存取權時位於 `../certrobox-reference/`。
- 文件索引見 `docs/README.md`。

## 正式規格與 Repository 現況
- 進度看 `docs/status.md`。「程式碼已存在」「已合併 main」「Milestone 已驗收」三者分開記錄，PR 合併或 CI 通過都不等於驗收。
- 正式 Milestone 只有 M0～M8。M1a 這類實作細分、跨功能 UI Polish 都不是 Milestone（D1）。
- 文件或規則提到的路徑若還不存在，一律標 **Planned**，不寫成已實作。

## 常用指令
- 後端（`cd backend`）：`uv run ruff check .`、`uv run ruff format --check .`、`uv run mypy app`、`uv run pytest -m "not lab"`（一般驗證排除實驗室測試；`lab` marker 已在 `pyproject.toml` 登記，但預設不排除，所以要明確加上 `-m "not lab"`）
- 實驗室測試（`@pytest.mark.lab`，例如 `tests/test_probe_lab.py`、`tests/test_truststore_lab.py`）只在使用者明確要求時手動執行。
- 前端（`cd frontend`）：`npm run lint`、`npm run typecheck`、`npm run test`、`npm run build`
- Compose 驗證：`docker compose -f deploy/docker-compose.yml --env-file deploy/.env.example config -q`
- 本機啟動：`docker compose -f deploy/docker-compose.yml up -d`

## 架構規則
- API 不直接連設備。推送與推送前後確認只在派送代理 crx-agent 執行（全合一模式時 crx-agent 內建於 worker）。中控台與 crx-agent 只透過定義好的工作協定溝通，不得寫成只能在同一台機器運作的寫法。
- 檢測由 worker 執行（M3-Q01）；指定由哪個 agent 檢測放 M5（M4-Q04）。Drift Scanner 的執行位置尚未決定（Q-31）；涉及時先問。
- crx-agent 程式放在 `backend/app/agent`（M4 WP-1 建立），不直接依賴 API 路由與資料庫（D3）。
- 每種設備一個 Connector，介面在 `app/connectors/base.py`（M4-Q01 已核准，M4 WP-1 建立）。Postcheck 是 crx-agent 工作流程的步驟，不要求 Connector 實作 `postcheck()`（D2）。**不得自行增減介面方法**，要改先提出。細節見 `.claude/rules/connectors.md`。
- 推送前後的 TLS 確認一律用 `app/probe`（M3 已建立）。
- 私鑰只能經 `app/vault` 加解密。
- 多租戶：所有查詢必須在後端以 tenant 過濾，並有測試證明跨租戶讀不到。
- 所有動作（含系統操作與推送）不論成功失敗都寫 audit_log。已核准的例外只有一般讀取與介面個人偏好（`docs/decisions.md` M1a「讀取不稽核」、M1e「個人偏好」），不得自行新增例外。
- 容器不掛 docker.sock；所有 Docker 操作只經主機上的 crx-docker（白名單動作）。
- Docker 網段不寫死在程式裡，一律讀 .env（預設 10.77.77.0/24）。
- 開發環境的 Compose 只把 nginx 開在 127.0.0.1:8443，不可開在 0.0.0.0（Docker 會繞過 UFW）。

## 按鈕（治理決策 D5）
- 正式規範是 DS `docs/ui/components/Button.md`（v2 沿用 D5 的四種按鈕）：主要、次要、文字、危險四種按鈕依 DS 定義的情境使用；`ActionButton` 也依 DS 情境使用。
- 表格內按鈕：`tableButton()`（tiny 外框；一般操作 `ink`、危險操作 `danger`，UI v2 W3-Q3）。確認對話框用 `useConfirmDialog`。
- 頁面與卡片的動作按鈕放在標題同一列、標題後面，起點固定：頁面用 `PageHeader`、卡片用 `CardHeader`；不放在卡片右上角（`#header-extra`）。細節見 `.claude/rules/frontend.md`。
- **過渡期**：`frontend/src/views/pages.spec.ts` 仍檢查舊的「除主要按鈕外一律外框」規則，另案修改前，新增 secondary / text / quaternary 按鈕會讓測試失敗。需要時先提出，不要自行改測試。細節見 `.claude/rules/frontend.md`。

## 測試規則
- 新功能要附測試；完成前跑過上面「常用指令」中適用的檢查。
- Connector 的測試要求見 `.claude/rules/connectors.md`。

## 工作方式
- 先提出計畫給我確認，再實作；一次只做一個 Milestone。
- Milestone 流程：`/start-milestone` → 實作 → `/verify-milestone` → `/finish-milestone`。
- 與使用者溝通、PR 說明、commit 說明一律使用繁體中文（台灣用語）。程式碼與註解用英文；UI 文字經 vue-i18n，預設繁體中文。
- 完成後用繁體中文摘要改了什麼，並把同樣的摘要寫進 PR 說明。
- 修改檔案一律用 Edit / Write 工具，不要用 sed -i、awk、perl -i、echo > 等 shell 方式。
- Git 分支、commit、PR 的規則見 `.claude/rules/git-workflow.md`。

## 禁止
- 機密檔案、私鑰、jt-ipam 程式碼、實驗室以外的位址等禁止事項見 `.claude/rules/security.md`（每次都會載入）。
