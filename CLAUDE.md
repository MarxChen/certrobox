# CertRoboX
憑證派送與檢測平台：集中保管憑證，推送到設備、連線確認，失敗自動換回。
完整設計見 docs/design.md，決策見 docs/decisions.md。與文件衝突時先問，不要自行改設計。

## 技術棧
Python 3.13 (uv) / FastAPI / SQLAlchemy 2 async + asyncpg / Alembic / PostgreSQL 18 / Valkey 9 + arq
Vue 3 + TypeScript + Vite + Naive UI + Pinia / Docker Compose / nginx

## 常用指令
- 後端測試：cd backend && uv run pytest
- 靜態檢查：cd backend && uv run ruff check . && uv run mypy app
- 前端：cd frontend && npm run lint && npm run build
- 本機啟動：docker compose -f deploy/docker-compose.yml up -d

## 架構規則
- API 不直接連設備；推送、確認、檢測只在派送代理 crx-agent 執行（全合一模式時 crx-agent 內建於 worker），中控台與 crx-agent 只透過定義好的工作協定溝通；不許寫成只能在同一台機器運作的寫法。
- 每種設備一個 Connector，實作 app/connectors/base.py 的介面：
  precheck / upload / bind / commit / postcheck / rollback / cleanup。
- 推送前後確認一律用 app/probe；檢測頁共用同一套。
- 私鑰只能經 app/vault 加解密；任何 log、例外訊息、稽核紀錄不得含私鑰或密碼。
- 多租戶：所有查詢必須在後端以 tenant 過濾，並有測試證明跨租戶讀不到。
- 所有動作（含系統操作與推送）不論成功失敗都寫 audit_log。
- 容器不掛 docker.sock；所有 Docker 操作只經主機上的 crx-docker（白名單動作）。
- Docker 網段不寫死在程式裡，一律讀 .env（預設 10.77.77.0/24）。
- 開發環境的 Compose 只把 nginx 開在 127.0.0.1:8443，不可開在 0.0.0.0（Docker 會繞過 UFW）。
- 按鈕一律要有可見外框：除了實心主要按鈕（n-button type="primary"）與真正的文字連結（RouterLink / crx-link），一律用 components/ActionButton.vue（一般操作 accent、危險操作 danger）；表格內用 tableButton()，確認對話框用 useConfirmDialog。不得使用 text、quaternary、secondary、tertiary、ghost 等無外框的 n-button；唯一例外是頂欄三個圖示按鈕（側欄收合、主題切換、使用者選單），白名單在 pages.spec.ts，不得新增頂欄以外的例外。

## 測試規則
- Connector 必須有 respx/模擬測試，涵蓋：成功、推完不是新憑證→回滾成功、回滾失敗、推送前不可達。
- 新功能要附測試；完成前跑過 pytest、ruff、mypy。

## 工作方式
- 先提出計畫給我確認，再實作；一次只做一個里程碑。
- 每個里程碑開新分支（feat/<里程碑>），完成且測試通過後推送，用 gh pr create 開 PR；不直接推 main、不強制推送。
- commit 採 Conventional Commits（feat / fix / docs / style / refactor / test / chore，破壞性變更加 !），說明用繁體中文。
- 與使用者溝通、PR 說明、commit 說明一律使用繁體中文（台灣用語）。
- 功能、安裝方式或設定有變時，在同一個 PR 更新 README.md 與 docs/；不手動修改 CHANGELOG.md（由 release-please 產生）。
- 完成後用繁體中文摘要改了什麼，並把同樣的摘要寫進 PR 說明。
- 程式碼與註解用英文；UI 文字經 vue-i18n，預設繁體中文。
- 修改檔案一律用 Edit / Write 工具，不要用 sed -i、awk、perl -i、echo > 等 shell 方式。

## 禁止
- 不讀、不印出 .env 與 lab/inventory.yaml；不 commit 任何金鑰、憑證私鑰、密碼。
- 不對實驗室以外的位址發出推送。
