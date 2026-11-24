# 實作決策紀錄

記錄實作過程中，設計文件（[design.md](design.md)）沒有寫明、需要選定做法的事項。若與 design.md 衝突，以 design.md 為準並先討論。

## M0 專案骨架（2026-11-24）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| Docker 網段來源 | 三個網路的網段分別由 `CRX_INGRESS_SUBNET`、`CRX_INTERNAL_SUBNET`、`CRX_EGRESS_SUBNET` 設定，Compose 內以 `${VAR:?}` 設為必填、不給預設值；預設值只寫在 `deploy/.env.example` | 遵守「網段不寫死在程式裡，一律讀 .env」；Compose 無法從一個 /24 自動切出 /27，所以拆成三個變數。另保留 `CRX_DOCKER_NETWORK` 記錄整體 /24，供日後 crx-docker 使用 |
| docker0 網段 | 不由 Compose 管理 | docker0 由 Docker daemon 的 `bip` 設定，屬主機層級，日後由 crx-docker 套用 |
| 資料庫遷移 | 一次性 `migrate` 容器執行 `alembic upgrade head`；api、worker、scheduler 等它成功結束才啟動 | 對應 design.md「容器與 Docker 網路」的 migrate 容器；避免多個容器同時遷移 |
| Scheduler | 用 APScheduler（AsyncIOScheduler），獨立容器、只跑一份 | 依 design.md「系統與元件清單」；工作本身之後交給 arq worker 執行 |
| 開發用 TLS 憑證 | nginx 首次啟動時，若 `nginx_tls` volume 內沒有憑證，自動產生自簽憑證（EC P-256，CN=localhost） | repo 內不放任何私鑰；正式環境改掛入正式憑證 |
| 轉發標頭信任範圍 | api 用 uvicorn `--forwarded-allow-ips=${CRX_INGRESS_SUBNET}`；nginx 覆寫（不附加）X-Forwarded-For 與 X-Real-IP | 對應 design.md「來源 IP 判定」：只信任 crx_ingress 上 nginx 的轉發標頭 |
| 設定傳遞 | Compose 以 `environment:` 插值傳入，不用 `env_file:` | 可用 `--env-file` 指定任意檔案啟動，也避免把 .env 內所有變數都塞進每個容器 |
| 版本號來源 | release-please `simple` 類型，manifest 起始 `0.0.0`、`initial-version: 0.1.0`（尚無 release tag 時，首版預設為 1.0.0）、`bump-minor-pre-major: true`；以 generic 標記同步 `backend/app/__init__.py` 的 `__version__`（/health 回傳此版本） | 前後端與映像共用一個系統版本號；`pyproject.toml` 與 `package.json` 的版本不對外使用，維持 0.0.0 |
| /health | 只做 liveness，不檢查資料庫與佇列 | 容器健康檢查與測試都不依賴外部服務；readiness 檢查之後再加 |
