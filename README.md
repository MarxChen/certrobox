# CertRoboX

憑證派送與檢測平台：集中保管憑證，推送到設備、連線確認，失敗自動換回；另附線上站台與憑證檔檢測工具。

> 已合併到 main 的實作：
>
> - M1a（M1 的實作細分）：組織（tenant）→ Site 兩層、RBAC、本機登入 + TOTP、帳號信任 IP、稽核 Log。
> - M1b：管理畫面、稽核 Log 查詢與 CSV 匯出。
> - M1e：介面風格。
> - M1d：密碼規則。
> - M1f：介面通用（路徑導覽、表格欄位設定、側欄選取標示、SVG Logo）。
> - M1c：SAML 2.0 與 OIDC（含 Google）登入，包括組織層級的外部帳號來源、email 網域綁定、帳號綁定與選配的自動建立、角色對應，以及 MFA 與信任 IP 規則。
> - P1 介面修正（跨功能，不是獨立里程碑）：按鈕外框、整頁版面、使用者子選單、多 IdP 導向。
> - M2 憑證庫：匯入（PEM、DER、P7B、PFX／P12，含 BER 編碼的 PFX）、驗證、私鑰信封加密、版本、自簽與 CSR、鏈補齊（AIA）、七種下載格式、清單與明細畫面。2026-12-06 專案負責人確認驗收。
> - M3 檢測：信任庫（五個平台的根憑證清單、版本、自動更新與手動上傳）、TLS 探測、規則引擎、廢止查詢（OCSP、CRL）、線上／憑證檔／憑證庫版本三種檢測（由 worker 執行）、本次更換政策、檢測畫面（新檢測、檢測紀錄、結果頁與憑證鏈圖）、憑證明細的版本檢測與萬用字元子網域設定。2026-12-08 專案負責人確認驗收。
>
> 合併到 main 不等於里程碑驗收完成；驗收狀態另行記錄，見 [docs/status.md](docs/status.md)。推送等業務功能尚未實作。完整設計見 [docs/design.md](docs/design.md)（原始設計的匯出副本），實作決策見 [docs/decisions.md](docs/decisions.md)。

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
lab/        實驗室設備清單（inventory.yaml 不進版控）、lab/idp 手動測試用的 Keycloak
```

## 需求

- [uv](https://docs.astral.sh/uv/)（會自動安裝 Python 3.13）
- Node.js 24 以上（版本見 `frontend/.nvmrc`）
- Docker Engine 與 Docker Compose v2

## 開發環境快速開始

```bash
cp deploy/.env.example deploy/.env
# 編輯 deploy/.env：至少把 POSTGRES_PASSWORD 改成隨機值

# 產生 vault 主金鑰（見下方「Vault 主金鑰」）
install -d -m 0700 deploy/secrets
(umask 022; openssl rand -base64 32 > deploy/secrets/master.key)

docker compose -f deploy/docker-compose.yml up -d --build

# 建立第一個系統管理員（互動輸入密碼；--trusted-ip 可重複，省略表示不限制來源）
docker compose -f deploy/docker-compose.yml exec api python -m app.cli create-admin admin
```

開啟 <https://127.0.0.1:8443> 登入。首次啟動 nginx 會自動產生開發用自簽憑證，瀏覽器會出現警告。API 健康檢查：`curl -k https://127.0.0.1:8443/health`。新建的帳號第一次登入必須先改密碼；兩階段認證（TOTP）在「我的帳號」設定。

以系統管理員登入後，從左側選單的管理畫面建立組織、Site 與使用者，再到使用者詳細頁指派角色、設定信任 IP。選單與按鈕依角色與範圍顯示（例如 Site 管理員只看得到自己的 Site、稽核員只看得到稽核 Log），實際權限一律由後端檢查。

| 畫面 | 需要的權限 | 內容 |
| --- | --- | --- |
| 組織與 Site | `tenant.read` | 組織與 Site 的新增、編輯、刪除（依 `tenant.*` / `site.*` 與範圍） |
| 使用者 › 本機帳號 | `user.read` | 搜尋、新增帳號（本機或外部；可同時指派角色、自動產生初始密碼）、複製帳號、解鎖、停用 / 啟用、重設密碼（可自動產生）與 TOTP（撤銷該帳號所有登入）、刪除、角色指派、指定密碼規則、管理他人信任 IP、外部帳號的身分綁定 |
| 使用者 › 外部帳號來源 | `idp.manage`（系統管理員、組織管理員） | SAML / OIDC 來源的新增、設定、啟用 / 停用、刪除；顯示要填到 IdP 的網址與 SP metadata。系統層級來源與允許的 email 網域只有系統管理員能改 |
| 使用者 › 密碼規則 | `password_policy.manage`（系統管理員、組織管理員） | 新增、編輯、複製、刪除密碼規則、設定 / 取消系統與組織預設；組織管理員只能管自己組織的規則（可複製系統規則到自己的組織），且每一項不得比系統預設寬鬆 |
| 稽核 Log | `audit.read` | 依時間、組織、Site、執行者、類別、動作、結果、追蹤編號篩選；匯出 CSV；「顯示稽核存取紀錄」切換；「欄位」可自選表格與 CSV 欄位、拖拉排序、調整寬度 |
| 系統設定 | `settings.manage`（系統管理員） | 信任 IP 上限、管理員 TOTP / 信任 IP 政策、是否記錄稽核 Log 查詢、公用信箱網域 |

側欄的「使用者」是可展開的子選單，依序為「本機帳號」「外部帳號來源」「密碼規則」（各自依權限顯示）。

查詢稽核 Log 預設會寫入 `audit.read`（同一人同一組條件 5 分鐘內只記一筆，可在系統設定關閉）；匯出一律寫入 `audit.export`。單次匯出上限由 `CRX_AUDIT_EXPORT_MAX_ROWS` 設定（預設 100000 筆）。CSV 預設含全部 20 欄（含 `prev_hash`、`hash`，可離線驗證；「推送目標」「憑證」兩欄是讀取時衍生的，不在雜湊範圍內）；在「欄位」取消任何驗證所需的欄位時，畫面會提示該檔案無法離線驗證。詳見 [docs/decisions.md](docs/decisions.md) 的 M1b、M1d 章節。

### 密碼規則

本機帳號的密碼要求由密碼規則決定（外部帳號不適用）：最短長度、各類字元最少碼數、不可包含帳號名稱、有效期限與到期提醒、密碼歷史、鎖定次數與時間、弱密碼清單檢查、強制啟用兩階段認證。升級後內建一組系統預設規則「predefined-pwd-rule」（依據 NIST SP 800-63B：12 字元、不要求字元組成、不可含帳號名稱、不限期限、不檢查歷史、5 次錯誤鎖 15 分鐘、檢查弱密碼、不強制 TOTP）。

- 套用順序：帳號指定的規則 → 組織預設 → 系統預設。組織規則每一項都不會比目前的系統預設寬鬆（儲存時檢查，執行時也逐項取較嚴的值）。
- 改密碼、管理員重設、建立帳號時依適用的規則檢查。登入時若密碼已到期，或目前的密碼不符合適用的規則（例如系統預設調嚴後），須先改密碼才能繼續使用（稽核 `password.expired` / `password.noncompliant`）。
- 規則要求兩階段認證時，尚未設定 TOTP 的本機帳號登入後只能先完成設定（稽核 `totp.enrollment_required`），也不能自行停用；同時須改密碼時先改密碼。
- 管理員重設密碼、建立帳號時可「自動產生密碼」：只在畫面上顯示一次，不保存、不寫入稽核與 log。
- 鎖定中的帳號可由管理員在使用者清單或詳細頁「解鎖」（稽核 `user.unlock`）。
- 鎖定次數與時間改由規則設定；原本的 `CRX_LOGIN_MAX_FAILURES` / `CRX_LOGIN_LOCKOUT_MINUTES` 已移除（留在 .env 裡也不會出錯，只是不再使用）。
- 弱密碼清單內建於 `backend/app/auth/data/`（來源與授權見該目錄的 README），離線 appliance 也能使用。
- 開發機若已套用過本分支早期版本的 migration 0003，需重建資料庫或先 downgrade 到 0002，做法見 [docs/decisions.md](docs/decisions.md) M1d「修改 migration 0003」。

### 外部身分登入（SAML / OIDC）

組織可用自己的身分系統登入：SAML 2.0（Entra ID、Google Workspace、FortiAuthenticator…）與 OIDC（Google 帳號、Entra ID、Okta、Keycloak…）。Google 以通用 OIDC 設定，issuer 填 `https://accounts.google.com`。

- **帳號類型**：
  - 本機帳號用密碼（+ TOTP）登入。
  - 外部帳號沒有本機密碼，只能經外部帳號來源登入。
  - 系統管理員必須是本機帳號，IdP 故障時永遠能用密碼 + TOTP 登入。
- **設定**：在「使用者 › 外部帳號來源」新增來源（類型 SAML 或 OIDC，層級為系統或某個組織）。詳細頁會顯示要填到 IdP 的資訊，都由 `CRX_PUBLIC_BASE_URL` 產生（開發環境為 `https://localhost:8443/…`）：
  - SAML：Entity ID、ACS URL、SP metadata 下載。
  - OIDC：Redirect URI。
- **IdP 設定**：
  - SAML 貼上或選擇 IdP metadata XML；平台不會從網址下載 metadata。
  - OIDC 填 issuer、client ID 與 client secret。secret 存入 vault，畫面只顯示「已設定 / 未設定」，不寫進 log 與稽核。
- **帳號對應**：
  - 以 IdP 的唯一識別（SAML NameID / OIDC sub）綁定帳號。
  - 首次登入時以 email 比對同組織的外部帳號。
  - 可開啟「首次登入自動建立」，預設角色唯讀，也可依屬性 / 群組做角色對應。
  - 允許的 email 網域全系統唯一（一個網域只屬於一個來源），只有系統管理員能設定；用於依網域導向與「自動建立」，自動建立時 email 網域必須屬於該來源。已綁定的帳號與管理員預先建立的外部帳號不受網域限制。
  - 公用信箱網域（gmail.com、outlook.com、yahoo.com、icloud.com 等，清單在系統設定調整）不可設為允許網域；這類使用者須由管理員預先建立外部帳號，首次登入時以 email 綁定。
- **MFA 與信任 IP**：
  - 外部帳號不套用密碼規則與「強制兩階段認證」，MFA 由 IdP 負責。
  - 可在來源開啟「另要求本機兩階段認證」。
  - 帳號信任 IP 照常檢查。
- **登入頁**：沒有任何啟用中的來源時，維持帳號 + 密碼同一頁；有啟用中的來源時改為先輸入帳號或 Email。依綁定或網域導向 IdP，或顯示密碼欄，並一律保留「改用密碼登入」。
  - 尚未綁定的外部帳號：所屬組織只有一個啟用中的來源時直接導向；有多個時顯示該組織的來源清單供選擇（只列該組織的來源，不會出現其他組織的）。規則見 [docs/decisions.md](docs/decisions.md)「多 IdP 導向規則」。
- **查詢限流**：`/api/auth/discover` 依來源 IP 每分鐘 30 次（`CRX_DISCOVER_RATE_PER_MINUTE`），超過回 429，也不計入帳號鎖定。
- **OIDC 對外連線**：discovery、token、JWKS 由 worker 代連。依設計只有 worker 在 crx_egress 上對外連線，api 不連外。
  - 走專用佇列 `crx:auth`，有自己的併發額度，不會排在推送後面。
  - 只連到依來源設定產生的網址。
  - discovery 與 JWKS 依 Cache-Control 快取（預設 1 小時）。
  - Google 需要 worker 能連外網；離線 appliance 只能用 SAML 或本機登入。
- **手動測試用 IdP**：見 [lab/idp/README.md](lab/idp/README.md)（Keycloak，不在正式 compose 內）。

詳細決定（安全檢查項目、稽核內容、LDAP / RADIUS 的擴充點）見 [docs/decisions.md](docs/decisions.md) M1c。

登入頁右上角的主題切換只是預覽，不會儲存；登入後套用帳號的偏好，並記在瀏覽器供下次的登入頁使用。

停止並清除資料：`docker compose -f deploy/docker-compose.yml down -v`

開發環境的 nginx 只綁 `127.0.0.1:8443`。Docker 發布的埠會繞過 UFW，所以不要改成 `0.0.0.0`。nginx 讓 `index.html` 每次重新驗證、`/assets/` 長期快取（不存在的檔案回 404），重建後重新載入即取得新版；重建前就開著的分頁，切換到尚未載入過的頁面時會自動整頁重新載入。

### Vault 主金鑰

TOTP secret、外部帳號來源的機密（OIDC client secret、SAML SP 簽章私鑰），以及之後的憑證私鑰、設備帳密，都以 AES-256-GCM 信封加密後才寫入資料庫；主金鑰不放在資料庫、`.env` 或映像內，而是 `deploy/secrets/master.key`（base64 編碼的 32 bytes），以 Compose secret 掛到 api 與 worker 的 `/run/secrets/crx_master_key`。

- `deploy/secrets/` 已列入 `.gitignore`，**不可 commit**。目錄設 0700 保護；檔案本身需可被容器內的非 root 使用者讀取，所以用 `umask 022` 產生。
- 主金鑰遺失＝已加密的資料無法解開（TOTP 需全部重新綁定）。請與資料庫備份**分開**保管。
- 未設定主金鑰時 API 仍可啟動，但無法設定 TOTP（回 `vault_unavailable`）。

### 維運指令（在 api 容器內執行）

| 指令 | 用途 |
| --- | --- |
| `python -m app.cli create-admin <帳號> [--email E] [--trusted-ip CIDR ...]` | 建立系統管理員 |
| `python -m app.cli user trusted-ip-reset <帳號> [--reason 原因]` | 救援：清空帳號的信任 IP 清單並登出其所有工作階段（日後由主機 `crx user trusted-ip reset` 包裝）。管理員仍能登入時，可改在管理畫面的使用者詳細頁「信任 IP」分頁修改他人的清單 |
| `python -m app.cli audit verify` | 驗證稽核 Log 的雜湊鏈 |

每個指令都會寫入稽核 Log（執行者 `system:cli`）。密碼只從互動輸入或 `--password-stdin` 讀取，不放在命令列參數。

## 後端

```bash
cd backend
uv sync                                   # 安裝相依套件
uv run pytest                             # 測試（需要 Docker，見下）
uv run ruff check . && uv run mypy app    # 靜態檢查
uv run ruff format .                      # 格式化
uv run uvicorn app.main:app --reload      # 本機啟動 API（http://127.0.0.1:8000）
```

設定一律從環境變數讀取（前綴 `CRX_`），見 `backend/app/core/config.py`。主要變數：

| 變數 | 預設 | 說明 |
| --- | --- | --- |
| `CRX_DB_HOST` / `CRX_DB_PASSWORD` … | — | 資料庫連線 |
| `CRX_TRUSTED_PROXIES` | 空 | 可提供 `X-Real-IP` 的來源（逗號分隔 IP / CIDR）；Compose 設為 nginx 的固定位址。空值＝一律採用 TCP 對端位址 |
| `CRX_MASTER_KEY_FILE` | 空 | vault 主金鑰檔路徑 |
| `CRX_SESSION_ABSOLUTE_HOURS` | 12 | 工作階段絕對時限。閒置逾時不再用環境變數，改在「系統設定」設定平台預設（1～480 分鐘，預設 30），組織可在組織資料另外設定；`CRX_SESSION_IDLE_MINUTES` 已停用，仍設定時 api 啟動會記一行警告 |
| `CRX_AUDIT_EXPORT_MAX_ROWS` | 100000 | 單次稽核 Log CSV 匯出的筆數上限（超過回 `export_too_large`） |
| `CRX_SESSION_COOKIE_SECURE` | `true` | 只在純 HTTP 的本機開發才可設 `false` |
| `CRX_SESSION_COOKIE_SAMESITE` | `strict` | 所有 cookie 屬性集中在 `app/auth/cookies.py`；SSO 回呼以一次性票交給前端完成登入，維持 `strict` 即可 |
| `CRX_PUBLIC_BASE_URL` | `https://localhost:8443` | 管理入口的對外網址；SSO 的 Redirect URI、SAML Entity ID 與 ACS URL 由它產生，變更後要更新所有 IdP |
| `CRX_SSO_ALLOW_INSECURE_HTTP` | `false` | 只在 lab 允許 http 的 OIDC issuer |
| `CRX_DOCKER_NETWORK` | 空（Compose 必填） | 平台的 Docker 網段；worker 代連一律不連到這個範圍 |
| `CRX_WORKER_MAX_JOBS` / `CRX_AUTH_WORKER_MAX_JOBS` | 10 / 10 | worker 一般佇列與登入佇列（`crx:auth`）的併發數 |
| `CRX_DISCOVER_RATE_PER_MINUTE` | 30 | 登入頁帳號查詢每個來源 IP 每分鐘的上限 |
| `CRX_CERT_KEY_UPLOAD_ENABLED` | `false` | 憑證匯入時可否上傳私鑰（PEM 私鑰、PFX／P12）。關閉時不能匯入新憑證，新版本只能沿用既有私鑰。只在開發與實驗室打開；正式部署要先通過 M2-Q13 評估（見下方「憑證匯入」） |
| `CRX_CERT_KEY_DOWNLOAD_ENABLED` | `false` | 可否下載含私鑰的格式（私鑰 PEM、fullchain＋私鑰、PFX）。公開格式（cert、chain、fullchain、DER）不受影響。只在開發與實驗室打開；正式部署要先通過 M2-Q13c 評估（見下方「憑證下載」） |
| `CRX_AGENT_DEVICE_NETWORKS` | 空 | 內建 crx-agent 可連的設備網段（CIDR，逗號分隔）；空值＝不連任何設備（M4 W2-f）。worker 使用 |
| `CRX_AGENT_FAULT_INJECTION` | `false` | 推送的故障注入，只在實驗室測試打開；開啟時 worker 啟動會寫 warning |
| `CRX_CERT_PARSE_WORKERS` / `CRX_CERT_PARSE_CPU_SECONDS` / `CRX_CERT_PARSE_MEMORY_MB` | 2 / 30 / 1536 | 憑證解析的同時處理數、每次的 CPU 秒數與記憶體上限（每次匯入在 api 容器內的獨立子程序解析） |

登入鎖定的次數與時間改由密碼規則設定（M1d），不再有對應的環境變數。

### 憑證匯入（M2 WP-3）

`/api/certificates`：匯入新憑證、匯入新版本、切換目前版本、編輯名稱／標籤／Site、清單與明細。規則見 [docs/decisions.md](docs/decisions.md) 的「M2 WP-3」章節；管理畫面在 WP-7。

- **上傳格式**：JSON，檔案內容以 base64 放在 `files[].data`（不用 multipart，避免 api 把上傳內容寫進暫存檔）。一次上傳的所有檔案組成一張憑證。
- **私鑰上傳開關**：預設關閉。在開發環境測試匯入時，於 `deploy/.env` 設 `CRX_CERT_KEY_UPLOAD_ENABLED=true` 後重建 api。正式部署：模式 A 已通過 Gate（2026-12-04 crx-dev 實測後專案負責人確認），可打開；模式 B／C 在 M2 期間維持未啟用。
- **PFX／P12**：DER 與 BER 編碼都接受（Windows、Java 匯出的檔案常是 BER）；解密前先檢查 KDF 參數，見 decisions.md「PKCS#12 的 BER 編碼」。
- **nginx**：`/api/certificates` 與 `/api/inspections`（檔案檢測，M3 WP-4b）底下的請求整個留在記憶體（`client_body_buffer_size` 等於上限 2 MB），不產生 `client_body_temp` 暫存檔；api 容器關閉 core dump。

### 憑證下載（M2 WP-4）

規則見 [docs/decisions.md](docs/decisions.md) 的「M2 WP-4」章節；畫面在 WP-7c（明細頁版本表的「下載」）。

- **公開格式**：`GET /api/certificates/{id}/versions/{version_id}/download?format=cert|chain|fullchain|der`，有 `cert.read` 即可，每次寫一筆稽核。
- **含私鑰格式**：`POST .../key-download`，body 為 `format`（`key`、`bundle`、`pfx`）、`reason`（必填）、PFX 另需 `pfx_password`（12～128 字）與 `pfx_algorithm`（`aes256` 預設、`3des` 舊設備相容）。需要 `cert.key_download`、憑證的每個 Site 都在範圍內，以及 5 分鐘內的重新驗證：`POST /api/auth/reauth` 送 `{"code": "123456"}`；沒有 TOTP 的本機帳號送 `{"password": "..."}`。
- **開關**：預設關閉。在開發環境測試時，於 `deploy/.env` 設 `CRX_CERT_KEY_DOWNLOAD_ENABLED=true` 後重建 api。正式部署：模式 A 已通過 Gate（2026-12-04 crx-dev 實測後專案負責人確認），可打開；模式 B／C 在 M2 期間維持未啟用。
- **nginx**：下載回應只放在記憶體緩衝（`proxy_max_temp_file_size 0`），不寫 `proxy_temp` 暫存檔；回應標示 `Cache-Control: no-store`。

### 鏈補齊（M2 WP-5）

規則見 [docs/decisions.md](docs/decisions.md) 的「M2 WP-5」章節；畫面在 WP-7c（明細頁「憑證鏈」對話框的「補齊鏈」）。

- **呼叫**：`POST /api/certificates/{id}/versions/{version_id}/complete-chain`（`cert.write`，憑證的每個 Site 都在範圍內）。先用同組織已存的中繼離線補，還沒接到根才請 worker 依憑證的 AIA（caIssuers）往上抓，api 最多等 35 秒。只改寫該版本存的中繼；葉、私鑰、指紋、版本號不變。
- **對外連線**：只有 worker（一般佇列 job `aia_fetch`）連線，api 不連外。只接受 `http`／`https`（`ldap://` 略過），允許私有網段，擋 loopback、link-local／雲端 metadata 與平台自己的 Docker 網段；最多 5 個網址、3 次轉址、每個回應 256 KB、整個工作 30 秒。不走 proxy。
- **結果**：回應列出補齊前後的鏈（每張的來源 `stored`／`tenant`／`aia`）、是否接到根、每個 AIA 網址的結果代碼；每次（含沒變、失敗）寫稽核 `certificate.chain_complete`。

### 自簽與 CSR（M2 WP-6）

規則見 [docs/decisions.md](docs/decisions.md) 的「M2 WP-6」章節；畫面在 WP-7。

- **自簽**：`POST /api/certificates/self-signed`（新憑證）或 `POST /api/certificates/{id}/versions/self-signed`（新版本）。金鑰類型 `rsa2048`／`rsa3072`／`rsa4096`／`ec_p256`／`ec_p384`；有效期 1～825 天（預設 365）；EKU 一律 `server_auth`，可加 `client_auth`；一律不是 CA；SAN（`dns`／`ip`）至少一個。
- **CSR**：`POST /api/certificates/csr` 建立一張還沒有版本的新憑證和它的 CSR；既有憑證換發用 `POST /api/certificates/{id}/csrs`（一張憑證同時只能有一張待簽 CSR）。回應含 CSR 的 PEM；之後可用 `GET .../csrs/{csr_id}/download` 再下載，或 `POST .../csrs/{csr_id}/cancel` 取消。
- **簽回**：把 CA 簽好的憑證用「匯入新版本」（`POST /api/certificates/{id}/versions`）上傳到同一張憑證，不必附私鑰；公鑰相同就自動配對，版本來源為 `csr`。新憑證的第一個版本自動成為目前版本。
- **私鑰**：在 api 的隔離子程序產生，直接交給 vault 加密，不經過 worker 佇列；不受私鑰上傳開關限制。

### 憑證畫面（M2 WP-7）

規則見 [docs/decisions.md](docs/decisions.md) 的「M2 WP-7」章節。WP-7a 完成清單與明細，WP-7b 完成匯入、自簽、CSR 的畫面，WP-7c 完成下載與補齊鏈的畫面。

- **畫面**：側欄「憑證」（需要 `cert.read`）。清單依剩餘天數排序，上方狀態鈕顯示各狀態張數，分頁可選每頁 20／50／100／200 筆（網址 `pageSize`，M5 WP-2d）；所有表格的分頁列都在表格下方靠左；明細頁可編輯名稱、標籤、Site、到期提醒天數，切換目前版本，查看每個版本存的憑證鏈與這張憑證的稽核紀錄。
- **建立**（需要 `cert.write`）：清單頁的「匯入憑證」（上傳憑證與私鑰，可多檔；私鑰上傳開關關閉時未啟用）、「建立自簽」、「產生 CSR」。被拒絕的匯入會列出每一項原因，不建立任何資料。明細頁可「匯入新版本」（可不附私鑰：配對待簽回的 CSR 或沿用舊私鑰）、「自簽新版本」、「產生換發 CSR」，以及下載或取消 CSR。
- **下載與補齊鏈**：版本表每一列的「下載」：完整鏈、憑證、中繼、DER 直接下載；私鑰、合併檔、PFX 需要 `cert.key_download`、部署開關、理由與重新驗證（有兩階段認證輸入驗證碼，沒有的本機帳號輸入登入密碼；5 分鐘內再下載不必重新輸入）。「憑證鏈」對話框有「補齊鏈」（需要 `cert.write`），結果列出補齊前後每張中繼的來源與 AIA 下載結果。
- **到期狀態**（Q-27 E2）：剩餘天數 < 0 已過期；≤ 組織的「緊急天數」（預設 7）緊急；≤ 到期提醒天數（憑證自己的，沒有就用組織的，預設 30）即將到期；其餘有效；還沒有版本的是「待簽回」。緊急天數在「組織與 Site」的組織資料設定（1～365，不可大於到期提醒天數）。
- **API**：`GET /api/certificates` 多了 `status`、`issuer`（`self_signed` 為自簽）、`intermediate`、`expires_after` 篩選與 `sort=days|name`；`GET /api/certificates/summary`（各狀態張數）、`GET /api/certificates/issuers`（簽發者與張數）、`GET /api/certificates/{id}/versions/{version_id}/chain`（版本存的鏈）。

### 信任庫（M3 WP-1）

規則見 [docs/decisions.md](docs/decisions.md) 的「M3 WP-1：信任庫」章節。檢測（WP-3 起）用信任庫判斷各平台是否信任一條憑證鏈。

- **平台與來源**：Microsoft、Apple、Chrome、Mozilla 用 [CCADB](https://www.ccadb.org/) 公布的各平台 TLS 報表；Android 用 AOSP `platform/external/conscrypt` 的 `apex/ca-certificates/files`。只有狀態為 `Included` 的根憑證算進版本；平台公布的限制（如 Mozilla 的 `Distrust for TLS After Date`）原樣保存。
- **更新**：worker 每週從上述網址下載（scheduler 每天 03:00 檢查，6 天內成功更新過的平台略過）；內容有變才建立新版本並設為使用中。系統設定「自動更新信任庫」可關閉。下載網址固定寫在程式裡，經 egress 的位址防護；worker 需要能連 `ccadb.my.salesforce-sites.com` 與 `android.googlesource.com`。
- **畫面**：側欄「檢測」群組的「信任庫」（WP-6a 從第一層移入；需要 `cert.read`，組織帳號也能看）。系統管理員可以「立即更新」、上傳手動下載的檔案（沒有網際網路的環境；CCADB 報表 CSV，或 AOSP 的 tar.gz／PEM，上限 7 MiB）、把舊版本設為使用中。每個動作不論成功失敗都寫稽核（`truststore.*`）。
- **實際下載測試**：`uv run pytest -m lab tests/test_truststore_lab.py -s`（需要網際網路，只在需要時手動執行）。
- **序號注意**：有幾張平台信任的根憑證序號是 0 或負數；升級 `cryptography` 前先跑上面的 `lab` 測試（見 decisions.md「M3 WP-1：信任庫」已知限制）。
- **資料來源標示**：CCADB 報表資料由 Common CA Database（CCADB）提供，依 [Community Data License Agreement – Permissive – Version 2.0](https://cdla.dev/permissive-2-0/) 授權使用。Android 憑證清單來自 Android Open Source Project。repo 不附任何信任庫資料。

### TLS 探測（M3 WP-2）

規則見 [docs/decisions.md](docs/decisions.md) 的「M3 WP-2：TLS 探測」章節。`app/probe` 是不依賴 API 與資料庫的程式庫，檢測（WP-4 起）與 M4 的推送前後確認共用。

- **輸入**：`example.com`、`example.com:8443`、`example.com@192.0.2.10`（只連指定位址，SNI 仍用網域）、IP 位址；國際化網域自動轉 punycode。
- **做什麼**：解析出的每個位址（最多 8 個）各連一次，記錄伺服器實際送出的憑證與順序、協商的 TLS 版本、支援的 TLS 1.0～1.3、`GET /` 的 `Server` 標頭與頁面標題。不驗證憑證（判斷在 WP-3）。握手被對方重置時同一位址重試一次，仍被重置時記為 `connection_reset`。
- **在哪裡執行**：worker（job `probe_run`，api 不連外）；每個位址都經位址防護，平台本機、雲端 metadata、平台 Docker 網段一律不連。不支援 STARTTLS，不經 HTTP Proxy。
- **實際站台測試**：`uv run pytest -m lab tests/test_probe_lab.py -s`（需要網際網路，只在需要時手動執行）。

### 規則引擎（M3 WP-3a）

規則見 [docs/decisions.md](docs/decisions.md) 的「M3 WP-3a：規則引擎（離線判斷）」章節。`app/checker` 是不依賴 API 與資料庫的程式庫：輸入 TLS 探測的結果（或檔案中的憑證）與各平台使用中的信任庫（worker 用 `app/truststore/anchors.py` 讀出），輸出 JSON 可序列化的檢測報告。

- **判斷**：主機名稱與 SAN（不退回 CN）、效期與即將到期、金鑰長度與簽章演算法、伺服器送出的鏈與應有順序（缺漏、順序錯、多餘、送錯中繼、自簽根、交互憑證）、五個平台各自建鏈與平台公布的限制（Mozilla、Chrome、Microsoft 的日期、網域與用途限制）、各位址的葉憑證是否相同、伺服器類型推測。
- **結論**：有錯誤為紅、只有警告為黃、其餘為綠；某平台不信任算錯誤，平台還沒有信任庫版本時顯示「未檢測」。
- `app/checker` 本身不連網路。線上檢測由 worker 的 `inspect_run` 工作執行（M3 WP-3b）：TLS 探測 → 判斷 → 缺中繼時經 AIA 補上再判斷 → 葉與中繼的廢止查詢（先 OCSP、再 CRL；廢止為錯誤、無法確認為警告）。所有下載都經 `app/egress` 的位址防護，一次檢測最多 6 次下載、20 秒，CRL 上限 10 MiB。規則見 decisions.md「M3 WP-3b：廢止查詢與 worker 檢測工作」。
- 檢測 API 與結果儲存在 WP-4，畫面在 WP-6。

### 檢測 API（M3 WP-4a）

規則見 [docs/decisions.md](docs/decisions.md) 的「M3 WP-4a：檢測 API（線上檢測）」章節。

- **線上檢測**：`POST /api/inspections/online`，每行一個目標（`host`、`host:port`、`host@ip`、IP、`*.example.com` 依系統設定的子網域展開），一次最多 20 行、展開後 50 個目標。API 只寫入排隊中的結果並放進佇列，由 worker 檢測後寫回；用 `GET /api/inspections?batch_id=...` 或 `GET /api/inspections/{id}` 輪詢。`GET /api/inspections/{id}/fullchain` 下載伺服器應送出的鏈（PEM）。
- **權限**：`inspect.run`（系統管理員、組織管理員、Site 管理員、操作員）、`inspect.read`（以上加唯讀）。組織帳號只能檢測自己憑證庫憑證 SAN 涵蓋的主機名稱；系統管理員不受限，可指定組織或留為平台層級。
- **上線前檢測**：`www.example.com@203.0.113.10`（可加 `:埠`）直接連到該 IP，TLS 的 SNI 與 HTTP 的 Host 仍用網域，適合網站或 WAF VIP 切換前檢查。組織帳號也可以用（WP-6b 起），網域須在自己憑證的 SAN 範圍內，IP 不限（含私有位址）；worker 的位址防護照擋 loopback、link-local、保留位址與 Docker 網段。worker 能連到不該讓組織探測的網段時，請用防火牆限制 `crx_egress` 的出口（見 decisions.md「M3 WP-6b」）。
- **稽核**：送出（`inspection.run`）、worker 完成每筆（`inspection.complete`，操作者為 `system`）、下載 fullchain。
- **檔案檢測（M3 WP-4b）**：`POST /api/inspections/file`，格式與上限同憑證匯入（PEM、DER、P7B、PFX）；在隔離子程序讀取，只保留公開憑證與私鑰是否成對，私鑰與密碼不儲存。私鑰上傳關閉時（`CRX_CERT_KEY_UPLOAD_ENABLED=false`）不能附私鑰。
- **版本檢測（M3 WP-4b）**：`POST /api/inspections/version`，檢測憑證庫某個版本的葉與鏈；需要能讀該憑證。
- **本次更換政策（M3 WP-5）**：`/api/replacement-policies` 管理「新中繼、舊中繼、應有鏈、發行日」規則；平台政策由系統管理員建立、所有組織適用，組織政策由組織管理員建立（權限 `policy.manage`）。葉的簽發者是政策的新或舊中繼時，檢測報告的每個位址會列出該政策「已完成／未完成」與原因；不影響綠黃紅結論。規則見 decisions.md「M3 WP-5：本次更換政策」。畫面在側欄「檢測」→「更換政策」（WP-6b）。
- **憑證庫整合（M3 WP-6b）**：憑證明細的版本表有「檢測」按鈕，「憑證鏈」對話框改用與結果頁相同的鏈圖。檢測紀錄的檔案與版本檢測以網站憑證名稱（CN，沒有時用 SAN）顯示。系統設定可改「萬用字元檢查的子網域」（1～30 個）。
- **檢測畫面（M3 WP-6a）**：側欄「檢測」群組的「新檢測」（線上或檔案）、「檢測紀錄」與結果頁。結果頁有各平台信任結果、每個 IP 的 TLS 版本、實際送出的鏈與順序、憑證鏈圖、問題與修正建議（含伺服器類型的設定位置）、更換政策結果，可下載 fullchain、匯出 JSON、列印或存成 PDF。報告的每個位址記錄協商的 TLS 版本與各版本是否支援（`tls_version`、`protocols`，WP-6a 前的結果沒有）。規則見 decisions.md「M3 WP-6a：檢測畫面」。
- 結果目前不會自動刪除（保留期限在 M7）。

### 推送目標與綁定（M4 WP-2a）

規則見 [docs/decisions.md](docs/decisions.md) 的「M4 WP-2a：推送目標與綁定」章節。

- **目標**：`/api/targets`，一台設備或主機，屬於一個 Site；種類必須是已登記的設備定義（`GET /api/device-kinds`）。目前有 `proxmox`（M4 WP-5b）、`fortigate`（M4 WP-6）、`fortiweb`（M5 WP-2）與 `fortiadc`（M5 WP-4）。
- **帳密**：`PUT /api/targets/{id}/credential`，經 vault 加密，**只能寫不能讀**；API 只回「已設定／未設定」與時間。
- **綁定**：`/api/targets/{id}/bindings`、`/api/bindings/{id}`，目標的一個服務與它應該送出的憑證。憑證要是全組織共用，或已連到目標的 Site。`GET /api/certificates/{id}/bindings` 列出憑證綁在哪裡。多個 Virtual Server 共用憑證的服務（FortiADC 的 `cert_group`）用 `confirms` 為每個 Virtual Server 各設一個 SSL Check 位址，取代 `confirm`；`POST /api/bindings/{id}/check?server=<名稱>` 只檢查其中一個（M5 WP-4m）。`adds_entry: true` 表示推送時新增範圍指定的成員，不更換現有的（只有 FortiADC 的 `cert_group`，M5 WP-4k）。`shared_store: true` 表示憑證放在整台設備共用的地方（FortiADC 的 Global），不放在範圍指定的 VDOM；建立後不能改（M5 WP-4p）。
- **權限**：`target.manage`（系統管理員、組織管理員、Site 管理員）新增、修改、刪除；讀取用 `cert.read`，依目標的 Site 過濾。有目標的 Site 不能刪除。
- 畫面在 WP-4。

### 推送工作（M4 WP-2b）

規則見 [docs/decisions.md](docs/decisions.md) 的「M4 WP-2b：推送工作」章節。

- **立即推送**：`POST /api/bindings/{id}/push`（權限 `push.execute`），版本預設是憑證的目前版本。同一目標同時只跑一個工作（409 `push_in_progress`）；目標鎖定時 409 `target_locked`。佇列裡只有工作編號，帳密與私鑰由 worker 從 vault 解密後交給內建的 crx-agent。
- **推送紀錄**：`GET /api/push-jobs`、`GET /api/push-jobs/{id}`（含每個步驟與確認結果），依 Site 過濾。
- **鎖定**：回滾失敗時鎖定目標，`POST /api/targets/{id}/unlock` 填理由解除（權限 `target.manage`）。
- **自動重試與整理**：設備連不上、逾時、API 錯誤時 60 分鐘後自動重試一次（系統設定 `push_retry_minutes`，5～1440 分鐘）；執行超過 30 分鐘的工作記為「未確認」（`worker_lost`）；成功推送 30 天後（`push_cleanup_days`，1～365 天）自動清理更舊的物件，永遠保留目前與前一版；沒有 SSL Check 位址、讀回設定確認的推送也一樣（M5 WP-3c）。同一台設備有多個綁定時，清理與從設備移除都保留其他綁定的目前與前一版，工作明細列出刪除的物件。兩個值都在「系統設定」畫面修改（M5 WP-2d）。
- **設備網段**：`deploy/.env` 的 `CRX_AGENT_DEVICE_NETWORKS`（CIDR，逗號分隔）。**空值＝不連任何設備**。開發與實驗室設 `10.16.0.0/24,172.16.0.0/24`，改完重建 worker。
- **稽核**：Site 管理員可以看自己 Site 的稽核 Log。
- 支援的設備：Proxmox VE、FortiGate（管理介面、SSL VPN、防火牆認證）、FortiWeb、FortiADC（見下面四節）。Ubuntu／AlmaLinux 等整個系統完成後再做。

### 管理介面指紋釘選與重傳回滾（M4 WP-5a）

規則見 [docs/decisions.md](docs/decisions.md) 的「M4 WP-5a：管理介面指紋釘選與重傳回滾」章節。

- **釘選**：`POST /api/targets/{id}/pins/fetch` 由 worker 讀出管理介面目前的憑證指紋（只做 TLS 握手，不送帳密；位址要在 `CRX_AGENT_DEVICE_NETWORKS` 內），確認後用 `PUT /api/targets/{id}/pins` 寫入（權限 `target.manage`，最多 10 個）。沒有釘選的目標，Connector 不會連它的管理 API。推送管理介面本身的憑證時，工作中同時接受新舊指紋；成功後自動改釘新的，回滾後維持舊的。
- **自動更新**（M5 WP-4t）：釘選過的目標，設備改出示別張憑證時，下一個工作在送出帳密前改用那一張並繼續，中控台改釘新的指紋（取代原本的全部指紋）、寫稽核 `target.pins_auto`、顯示在通知鈴與目標頁，直到有人確認。同一個工作只更新一次。從來沒有釘選過、或管理位址改過還沒有人確認的目標不會自動更新。**代價**：能攔截中控台與設備之間連線的人可以冒充設備並收到帳密，降低風險的做法見 `docs/connectors/` 各設備的說明。
- **指紋的主體、簽發者、到期日**（M5 WP-2c）：讀取指紋與推送換釘時，中控台把讀到的憑證或推送的版本的主體、簽發者、到期日一併存下（`target.tls_pin_info`），目標頁的指紋表直接顯示，到期日依組織的到期規則標示已過期、緊急、即將到期。手動加入或更早釘選的指紋，在同組織的憑證庫有同指紋的版本時補上（只用你看得到的憑證），否則空白；重新「讀取目前指紋」後就有資料。釘選時不接受畫面送來的這些文字。
- **單一憑證設備的回滾**（Proxmox VE）：回滾時重傳憑證庫裡與推送前相同的版本。憑證庫沒有這張時拒絕推送，除非立即推送時帶 `"accept_no_rollback": true`（寫稽核）。

### Proxmox VE（M4 WP-5b）

說明、權限與 Token 建立步驟見 [docs/connectors/proxmox.md](docs/connectors/proxmox.md)（**尚未實機驗證**）。

- 種類 `proxmox`，一個節點一個目標：參數 `node`（節點名稱）、帳密 `token_id`／`token_secret`（API Token，專用帳號，角色只有 `Sys.Audit`、`Sys.Modify`），埠 8006，服務 `management`。
- 建好目標後先讀取並釘選管理介面指紋，再推送。推送 = 寫入自訂憑證 → 重新載入 pveproxy → TLS 確認；失敗時回滾（推送前是節點自己的憑證就刪除自訂憑證，否則重傳憑證庫的舊版本）。
- 實驗室測試：`cd backend && uv run pytest -m lab tests/test_proxmox_lab.py -s`（只在需要時手動執行；讀 `lab/inventory.yaml`，格式見 `lab/inventory.example.yaml`）。

### FortiGate（M4 WP-6、M5 WP-3）

說明、權限與 Token 建立步驟見 [docs/connectors/fortigate.md](docs/connectors/fortigate.md)（管理介面經 FG-VM 實機驗證；SSL VPN、防火牆認證與 VDOM **尚未實機驗證**）。

- 種類 `fortigate`，一台 FortiGate 一個目標：沒有參數，帳密 `api_token`（REST API 管理員的 Token，信任主機只填中控台），埠是 HTTPS 管理埠。服務 `management`（管理介面，設定檔要有「系統」設定讀寫）、`sslvpn`（SSL VPN）、`auth`（防火牆認證與 Captive Portal）；後兩者要再加「VPN」「使用者與認證」讀寫。
- `sslvpn`、`auth` 的綁定有選填的 VDOM（留空＝`root`；目標頁可以「從設備讀取」VDOM 清單）。其他 VDOM 的憑證匯入該 VDOM，不放全域。REST API 管理員的 VDOM 清單要包含每個要綁的 VDOM，否則 FortiGate 回 403。SSL Check 位址可留空（不確認）；要確認就填服務的監聽位址（SSL VPN 埠、認證預設 1003）。
- 推送 = 中繼匯入 CA 庫 → 憑證與私鑰以 PKCS#12 匯入（標記為 CertRoboX 匯入）→ 設定 `admin-server-cert`／`servercert`／`auth-cert` → TLS 確認；失敗時綁回推送前的物件。同一張憑證綁到同一個 VDOM 的多個服務只匯入一次。延後清理只刪有標記、沒在使用的舊憑證。
- 從設備移除時，管理介面換回出廠的 `Fortinet_GUI_Server`，SSL VPN 與防火牆認證換回 `Fortinet_Factory`。
- 實驗室測試：`cd backend && uv run pytest -m lab tests/test_fortigate_lab.py -s`（管理介面）、`tests/test_fortigate_services_lab.py`（`root` 的 SSL VPN 與防火牆認證）（只在需要時手動執行）。

### FortiWeb（M5 WP-2、WP-2b、WP-2i）

說明、權限與專用管理員建立步驟見 [docs/connectors/fortiweb.md](docs/connectors/fortiweb.md)（讀取路徑經唯讀診斷驗證；policy／SNI 庫與管理介面憑證庫的匯入經實驗室寫入測試確認；管理介面庫用 GUI 的上傳方式，完整推送待實機確認）。

- 種類 `fortiweb`，一台 FortiWeb 一個目標：參數 `adoms`（選填，開了 ADOM 時「從設備讀取」要讀的 ADOM，逗號分隔，`root` 以外最多 16 個；照填的內容保存，預設 `root`，`root` 一律先讀），帳密 `username`／`password`（FortiWeb REST API 沒有 Token，用專用管理員，信任主機只填中控台），埠 443。
- 服務：`management`（管理介面，需要 `admingrp` 讀寫）、`server_policy`（範圍 `policy`，選填 `adom`）、`sni`（範圍 `sni`＋`domain`，選填 `adom`）。
- ADOM（M5 WP-2i，依文件實作、未實機驗證）：範圍有 `adom` 的綁定用那個 ADOM 登入（HA 檢查與 `management` 用 `root`）；`adom` 留空或 `root` 等同沒有 ADOM。
- 推送 = 中繼匯入中繼 CA 庫並建立群組 `<憑證物件名稱>_chaincagrp`（M5 WP-2d；之前建立的同名群組仍會沿用與清理）→ 憑證與加密的私鑰匯入（標記為 CertRoboX 匯入）→ 換上憑證與群組 → TLS 確認；失敗時綁回推送前的憑證與群組。`management` 從設備移除時換回出廠 `defaulthttpscert`；`server_policy`、`sni` 只在設備上沒有任何地方使用這張憑證時刪除，不改動 policy／SNI 的設定（M5 WP-2b）。
- 讀取設備（M5 WP-2b）：`POST /api/targets/{id}/inventory`（權限 `target.manage`，寫稽核）經 agent 讀取 server policy、SNI 成員（含使用它的 policy）與憑證，`GET` 取最後一次讀取；新增綁定時可從下拉清單選範圍。`GET /api/bindings/{id}/removal` 回答刪除綁定時能不能從設備刪除憑證。
- 實驗室測試：`cd backend && uv run pytest -m lab tests/test_fortiweb_lab.py -s`（只在需要時手動執行）。

### FortiADC（M5 WP-4）

說明、權限與 Token 建立步驟見 [docs/connectors/fortiadc.md](docs/connectors/fortiadc.md)（讀取、匯入、換群組成員與建立群組經 7.6.8、8.0.4 的實驗室探測確認，完整的推送、回滾與移除在 7.6.8 確認；推送到全域群組在 8.0.4 確認；換管理介面憑證、憑證與群組放在 VDOM 的完整推送、Real Server SSL Profile 與 DNS over TLS／HTTPS 的完整推送、HA **尚未實機驗證**）。

- 種類 `fortiadc`，一台 FortiADC 一個目標：沒有參數，帳密 `api_token`（REST API 管理員的 Token，Global Admin = Yes，信任主機只填中控台），埠 443。
- **出廠的管理介面憑證每台都一樣**，只釘選它分不出是哪一台；正式環境先換掉它再釘選、交出 Token。
- 服務：`management`（管理介面）、`cert_group`（範圍 `group` 群組名稱＋`member` 成員編號，選填 `vdom`，全域的群組是 `global`）。內建群組、雙憑證與 OCSP Stapling 的成員不支援；請先建立自己的 Local Certificate Group，並在 Client SSL Profile 選用。
- 另外兩種服務（M5 WP-4n）：`server_ssl`（範圍 `profile`，選填 `vdom`）換 Real Server SSL Profile 的憑證，也就是後端要求用戶端憑證時 FortiADC 出示的那一張；`dns_tls`（選填 `vdom`）換 DNS over TLS 與 DNS over HTTPS 共用的憑證。推送只改選哪一張憑證，失敗時改回原本的憑證或空白；不匯入中繼。內建的 Profile 要先在設備上複製一份。網站訪客看不到 `server_ssl` 的憑證，所以沒有 SSL Check，後端不接受新憑證時 CertRoboX 看不出來。
- 每個 Virtual Server 自己的憑證群組（M5 WP-4b、WP-4c、WP-4p）：Virtual Server 使用內建群組、全域群組或與別人共用的群組時，新增綁定會出現「為這個 Virtual Server 建立自己的憑證群組」開關，預設開啟。推送會在 Virtual Server 所在的 VDOM 建立群組 `crx-<Profile 名稱>_<VDOM>_certgrp`（沒開 VDOM 時不含 VDOM，M5 WP-4r），帶著原本群組的其他憑證，再讓 Client SSL Profile 改用它；失敗時改回原本的群組。內建的 Profile 要先在設備上複製一份。多個 Virtual Server 共用一個 Profile 時建立一個群組，一起改用、一起換憑證（最多 100 個，M5 WP-4u，未實機驗證）；要讓其中一個用不同的憑證，才需要複製 Profile。
- 憑證放在哪裡（M5 WP-4p）：開了 VDOM 時，新增綁定可以選憑證放在這個 VDOM（預設，例如 `www_804-vd1_20270304`）或 Global（所有 VDOM 共用一份，包括私鑰，例如 `g_www-20270304`，M5 WP-4s）。建立後不能改。
- 推送 = 中繼匯入中繼 CA 庫並建立群組 → 憑證與加密的私鑰匯入（標記為 CertRoboX 匯入）→ 換上成員的憑證與中繼群組 → TLS 確認；失敗時綁回推送前的憑證與群組。中繼跟著憑證命名（`<憑證名稱>_chainca`、`<憑證名稱>_chaincagrp`，最長 35 字，M5 WP-4d）；開了 VDOM 時，VDOM 的群組結尾是 `_<VDOM>_chaincagrp`，全域的開頭是 `g_`（M5 WP-4r），名稱最長 63 字；憑證群組在 VDOM 時，中繼群組也在那個 VDOM（M5 WP-4s）。從設備移除後連不到 SSL Check 位址時，讀回設備設定確認，再刪除憑證（M5 WP-4s）。開了 VDOM 時，全域的群組只匯入一份到全域，使用它的所有 VDOM 一起換（M5 WP-4i）；VDOM 自己的群組依綁定的選擇匯入那個 VDOM 或全域（M5 WP-4p）。使用同一個群組的 Virtual Server 會一起換。
- 從設備移除時，管理介面換回出廠 `Factory`；`cert_group` 還在使用 CertRoboX 推送的憑證時，先換回推送前的憑證（推送時建立的群組則讓 Profile 改回推送前的群組並刪除該群組），再刪除（M5 WP-4c、WP-4p）。推送前的憑證或群組已不在設備上，或建立的群組裡有推送前的群組沒有的憑證時，不改設備。讀取設備的 API 與 FortiWeb 相同，列出群組成員與使用它的 Virtual Server。
- 新增綁定（M5 WP-4b）：上次讀取超過 10 分鐘時會自動讀一次設備（M5 WP-4f，FortiWeb 與 FortiGate 也適用），也可以按「從設備讀取」；選 Virtual Server 後，自動帶出 Client SSL Profile、憑證群組與成員，以階梯圖顯示；群組有多張憑證（SNI）時再選要換哪一張。讀不到設備，或群組還沒有 Virtual Server 使用時，可以改成手動填寫，不必選 Virtual Server。
- FortiADC 的畫面以 Virtual Server 為主（M5 WP-4j）：設備清單、綁定清單、推送紀錄與拓撲圖都寫 Virtual Server 與它的 VDOM。使用同一個憑證群組的 Virtual Server 共用一個綁定，選到已經綁定的會直接打開那個綁定。使用中的憑證是 CertRoboX 管理的，就自動選好並顯示 CertRoboX 的名稱與版本。清單另外列出 Virtual Server 的 IP 與埠，以及 SNI（Client SSL Profile 的「Client SNI Required」）是否啟用（M5 WP-4l）。綁定清單一個 Virtual Server 一列，另有 SSL Profile 欄（M5 WP-4m）。
- 每個 Virtual Server 各自 SSL Check（M5 WP-4m）：共用一張憑證的 Virtual Server 各有自己的位址與狀態，推送前後逐一確認並顯示結果。**共用時 SSL Check 只供參考**（M5 WP-4u）：不擋下推送，也不因此回滾；能不能推送看設備連線，有沒有完成看推送後從設備讀回的憑證值，不是新憑證才回滾。SSL Check 沒通過時結果是「已寫入，設備設定已確認」，並標示是哪一個 Virtual Server，網站要自行測試。只有一個 Virtual Server 使用的憑證維持原本的規則：位址填錯就在改動設備之前停下，沒有換成功就回滾。Virtual Server 開著「Client SNI Required」時，位址要有網域，例如 `www.example.com@172.16.0.164:443`；表單會自動帶入，只填 IP 又連不到時，推送也在改動設備之前停下（M5 WP-4r）。
- 加一張其他網域的憑證（SNI，M5 WP-4k）：新增綁定時打開開關，推送會在憑證群組新增一個成員，原本的憑證與預設憑證不變。SSL Check 位址要有新憑證的網域；群組裡已有憑證涵蓋這個網域時，推送前就停下。回滾與從設備移除只刪除新增的成員（8.0.4 已實機確認，7.6.8 尚未驗證）。
- 實驗室測試：`cd backend && uv run pytest -m lab tests/test_fortiadc_lab.py -s`（只在需要時手動執行）。

測試會用 Docker SDK 啟動一個 `postgres:18` 容器（只綁 127.0.0.1、隨機埠，測試結束即移除），先跑 Alembic 遷移建立範本資料庫，每個測試再複製一份乾淨的資料庫。已有 PostgreSQL 時可設 `CRX_TEST_DATABASE_URL=postgresql://user:pass@host:port/postgres` 改用它（帳號需能建立資料庫）。

資料庫遷移：`uv run alembic revision --autogenerate -m "..."` 建立，`uv run alembic upgrade head` 套用。Compose 啟動時由一次性的 `migrate` 容器自動套用。

## 前端

```bash
cd frontend
npm ci
npm run dev        # http://127.0.0.1:5173，/api 與 /health 代理到 127.0.0.1:8000
npm run lint
npm run typecheck
npm run test       # Vitest 單元測試
npm run build
npm run tokens     # docs/ui 更新後，重新產生 tokens.css / tokens.ts / components.css
```

UI 文字一律放在 `src/i18n/locales/`，預設繁體中文。

### 推送畫面（M4 WP-4）

- 選單「推送 → 推送目標」：新增目標（種類、Site、主機、埠；主機是網域名稱時可選填登錄 IP；設備參數依種類自動產生欄位）→ 在目標頁設定帳密（密碼與 Token 只能寫入；帳號、Token ID 這類識別欄位會顯示，更換時預先帶入）→「讀取目前指紋」並與設備畫面比對後釘選 → 新增綁定（服務、憑證、SSL Check 位址）。
- SSL Check 位址是這個服務對外出示憑證的位址，推送前後連線比對指紋，失敗時回滾。管理服務會自動帶入目標的「主機（@登錄 IP）:埠」，沒有修改或留空時跟著目標的設定（M5 WP-4h）；其他服務留空就不做 TLS 檢查，改在推送後讀回設備的設定：指向這次推送的憑證時結果是「已寫入，設備設定已確認」，否則「已寫入，未能確認」（M5 WP-3b）。推送前就連不到 SSL Check 位址時，推送後只再試一次。推送前位址出示的不是這個服務目前的憑證時就停下，不改設備；FortiADC 先對照 Virtual Server 的 IP 與埠，新增綁定時也會自動帶入（M5 WP-4e），位址不符又只出示出廠憑證時一樣停下（M5 WP-4h）。綁定表格有「SSL Check 狀態」（一致／舊版本／不一致／連不到／尚未檢查／未設定），有 `push.execute` 的人可按「SSL Check」立即檢查一次（唯讀 TLS 握手，同一綁定 30 秒一次；FortiADC 每個 Virtual Server 各自檢查、各自計時，M5 WP-4m）。
- 刪除綁定時，若這種設備的服務有登記原本的憑證（PVE 管理介面：`pve-ssl.pem`），且你同時有 `target.manage` 與 `push.execute`，可勾選「也從設備移除這張憑證」：排一個「從設備移除」工作，先確認設備上的是這張憑證，再換回設備原本的憑證並確認；成功後才刪除綁定，失敗時綁定保留，不回滾。管理介面移除後，指紋自動改釘設備換回的憑證（M5 WP-4t）。
- 目標被回滾失敗鎖定時，目標頁上方有紅色提示，有 `target.manage` 的人填理由後可解除。
- 憑證明細的「綁定」區塊列出這張憑證綁在哪些目標；標題後面的「在拓撲圖查看」打開憑證拓撲圖。
- 選單「憑證拓撲圖」（UI v2 WP-4）：唯讀畫板，可「從憑證看」（憑證 → 綁定服務 → 目標裝置）或「從裝置看」（反過來）。一打開先畫出看得到的全部綁定（最多 200 個，超過時提示縮小範圍），上方選擇器選一張憑證或一台裝置就只畫它，清除後回到全部；網址 `/topology?certificate=<id>` 或 `/topology?target=<id>` 可直接開啟。服務節點顯示最近一次推送結果與 SSL Check 裡較差的一個（M5 WP-4q2），裝置節點取它底下服務最差的狀態，連線在推送失敗、已回滾或 SSL Check 不一致時改用狀態色。可縮放（Ctrl + 滾輪、觸控板捏合或左下的 −／+；一般滾輪只捲動頁面）、拖曳平移、拖動節點（不儲存位置），卡片超過 10 張時右下出現小地圖；左下的「放大檢視」把左側選單暫時縮成圖示、拓撲圖佔滿頂欄以下的視窗（「還原」或 Esc 回來，不改選單的儲存設定）。卡片依實際畫出的高度排列，不會重疊；「綁定服務」卡片較寬（400px），長名稱多半一行放得下（M5 WP-2d 與後續修正）；「綁定服務」卡片第一列是設備名稱，名稱列用短寫法（例如 `SNI: SNI_172.16.0.161, 網域: .*`），SNI 卡片另顯示目標上次「從設備讀取」時哪些 Server Policy 使用它（沒有被使用時用警告色）與讀取時間（M5 WP-2e）；FortiADC 一個 Virtual Server 一張卡片，列出它的每張憑證與各自的推送結果、SSL Check 狀態，群組有兩張以上的憑證時標示「Multi-Cert」，強制用戶端送出網域名稱時標示「SNI」（M5 WP-4q、WP-4q2）；左下的百分比可以直接輸入（20～200%）；「預設」按鈕的選單可以「將比例設為預設值」、「回自定預設比例」，預設是百分比時另有「重設比例」改回符合畫面（存成個人偏好，固定比例時置中打開，M5 WP-2g、WP-2h）；推送時無法確認、之後 SSL Check 一致的服務顯示「已由 SSL Check 確認」（M5 WP-2f）；拓撲圖預設佔滿視窗，畫面最下面留出「關聯清單」標題列（M5 WP-2h）；點憑證或裝置卡片的名稱可選「在拓撲圖查看」或「明細頁」（M5 WP-2g）；畫板下方的「關聯清單」預設收合，列出同樣的資料，點憑證或裝置名稱就在拓撲圖篩選它，「操作」欄的「憑證明細」「裝置明細」進明細頁（M5 WP-2f）；列印時只印清單。資料來自 `GET /api/topology/overview`、`GET /api/topology/certificates/{id}`、`GET /api/topology/targets/{id}`（需要 `cert.read`，依組織與 Site 過濾）。推送紀錄明細、推送目標明細也有入口。
- 立即推送：目標頁或憑證明細的綁定表格按「立即推送」（需要 `push.execute`），選版本（預設目前版本）後送出，畫面會跳到這個工作的明細。「接受無法回滾」預設不勾，只在設備上原本的憑證不在憑證庫、推送因此未執行，而且你確認可以接受時才勾。
- **強制推送**（M5 WP-4t）：立即推送的開關，每次都預設關閉，管理介面不提供。打開後 SSL Check 照樣執行並顯示，但不擋下推送也不因此回滾；改以推送後從設備讀回的物件名稱與憑證值判斷，不是新憑證就回滾，設備沒有提供憑證值時結果是「無法確認」。設備連不到、登入失敗、指紋不符、匯入或套用失敗仍會停止或回滾。SSL Check 沒通過時結果是「已寫入，設備設定已確認」並附註，網站要自行測試。工作明細與稽核會記下強制推送。
- 選單「推送 → 推送紀錄」：所有推送與清理工作，可依結果、狀態、類型篩選。工作明細有設備自己回報的憑證（推送前後的物件名稱與指紋，FortiADC 是序號、SHA-1、公鑰 SHA-256；稽核也記一份，M5 WP-4t）、SSL Check 看到的指紋與步驟時間軸，排隊中或執行中每 3 秒更新。目標頁與憑證明細也有各自的推送紀錄。
- 推送目標清單可用名稱、主機或 IP 搜尋；組織清單可用組織或 Site 名稱搜尋（網址 `?q=`）。

### 頂欄：全域搜尋與通知鈴（UI v2 WP-5）

- 全域搜尋：頂欄右側的搜尋框（按 `/` 開始輸入），輸入 2 個字以上就分組列出憑證（名稱、Subject、SAN、指紋、序號）、推送目標（名稱、主機、IP），平台帳號另有組織與 Site。每組最多 5 筆，「查看全部」打開該清單並帶入同樣的搜尋字。上下鍵移動、Enter 開啟、Esc 關閉。資料來自 `GET /api/search?q=`，每組的範圍與它的清單相同（依組織與 Site 過濾）。
- 通知鈴：最近 7 天需要處理的推送結果（失敗、未執行、已回滾、回滾失敗、無法確認），緊急與已過期的憑證，以及管理介面憑證已變更、指紋自動更新的推送目標（M5 WP-4t），每組最多 10 筆。有新項目時鈴的右上角出現紅點，打開後算已讀（記在個人偏好，不寫稽核）。每 2 分鐘在背景更新一次，不延長閒置時間。資料來自 `GET /api/notifications`、`POST /api/notifications/seen`（需要 `cert.read`）。M7 通知中心完成後改接事件。

### 介面風格

- 規範在 `docs/ui/`（Design System v2 的正本；修改要經專案負責人核准，在 PR 中改）。`npm run tokens` 由 `docs/ui/tokens.json` 與 `components.css` 產生 `src/styles/tokens.css`（`[data-theme="dark"]` / `[data-theme="light"]` 兩組 CSS 變數）、`src/theme/tokens.ts`（給 Naive UI themeOverrides 用）與 `src/styles/components.css`。產物要 commit：Docker build 的 context 不含 `docs/`；測試會檢查產物與 `docs/ui` 一致。
- 字型 Noto Sans TC、JetBrains Mono 以 `@fontsource` 打包進前端，不連外部 CDN（正式環境離線也能顯示）。
- 圖示只用 `@vicons/tabler`。
- 主題（跟隨系統 / 深色 / 淺色）、表格密度（緊湊 32px / 寬鬆 40px）與側欄收合是個人偏好：登入後存在帳號（`PATCH /api/me/preferences`），主題與密度另記在瀏覽器 localStorage 供登入頁使用。頂欄可切換主題，使用者選單與「我的帳號」可切換密度。
- 版面：整頁捲動，外框至少與視窗等高（內容不足一頁時背景仍延伸到底）；頂欄與側欄 sticky，捲動內容時不動。側欄收合按鈕（漢堡圖示）在頂欄 Logo 左側；窄螢幕預設收合，切換頁面後再收合。
- 按鈕（全站規則）：除了實心的主要按鈕（`type="primary"`）與真正的文字連結，按鈕一律用 `ActionButton`（一般操作 accent 外框與文字，危險操作 `danger` 為 status-critical）；表格內用 `TableActionButton` / `tableButton()`（tiny 尺寸），確認對話框用 `useConfirmDialog`。唯一例外是頂欄的三個圖示按鈕（側欄收合、主題切換、使用者選單）。`pages.spec.ts` 會靜態掃描所有 `.vue` 並檢查掛載後的按鈕。
- 共用元件：`BrandMark`（圖形標誌 SVG，依深淺主題切換 + 文字標誌）、`StatusBadge`（狀態徽章）、`KpiTile`（KPI 磚）、`ActionButton`（外框按鈕）、`ThemeSwitcher`、`AppBreadcrumb`（路徑導覽）。
- 路徑導覽：巢狀頁面（例如組織詳細、使用者詳細）的標題上方顯示「上層 › 目前」，每層可點回；層級由路由的 `meta.parent` 與 `meta.title` 定義，側欄選單（含可展開的群組）在 `src/router/menu.ts`。群組內的頁面前面加上群組名稱（不可點），例如「使用者 › 密碼規則」。清單的篩選與分頁放在網址（`useListQuery`），從麵包屑或瀏覽器上一頁回到清單時，篩選、頁碼與捲動位置都會保留。
- 表格欄位設定：每個表格右上角的「欄位」可勾選顯示欄位、拖拉排序（面板或表頭）、拖拉表頭右緣調整寬度（雙擊還原）、還原預設，設定存在帳號偏好；第一欄（名稱、帳號）與「操作」欄固定在兩側、不可隱藏，橫向捲動時保持可見。稽核 Log 另可勾選 CSV 匯出欄位。

## Docker 網路

網段只從 `deploy/.env` 讀取，Compose 內沒有預設值；預設整體使用 `10.77.77.0/24`。

| 網路 | 變數 | 預設網段 | 成員 |
| --- | --- | --- | --- |
| docker0 | —（由 Docker daemon 設定） | 10.77.77.0/27 | 不使用 |
| crx_ingress（internal，無法對外） | `CRX_INGRESS_SUBNET` | 10.77.77.32/27 | nginx（固定 `CRX_NGINX_IP`，預設 10.77.77.62）、api |
| crx_internal（internal，無法對外） | `CRX_INTERNAL_SUBNET` | 10.77.77.64/27 | api、worker、scheduler、migrate、postgres、valkey |
| crx_egress | `CRX_EGRESS_SUBNET` | 10.77.77.96/27 | worker（推送、檢測、OIDC 代連、AIA 與信任庫下載） |
| crx_edge | `CRX_EDGE_SUBNET` | 10.77.77.128/27 | 只有 nginx（對外開的 port 經這個網路） |
| 保留 | — | 10.77.77.160/27 起 | 日後擴充 |

api 只在兩個 internal 網路上，沒有對外路由，連不到外網；對外連線一律由 worker 在 crx_egress 上執行。nginx 需要一個非 internal 的網路才能開 port，所以另外放在只有它自己的 crx_edge。

**從舊版升級**：`deploy/.env` 要加上 `CRX_EDGE_SUBNET`（預設 `10.77.77.128/27`，不可與其他網段重疊），並先 `docker compose -f deploy/docker-compose.yml down`（不加 `-v`，資料保留）再 `up -d`，讓 Docker 重建網路；已存在的網路不會自動改成 internal。

所有容器都不掛 `docker.sock`；日後的 Docker 操作只經主機上的 crx-docker。

**來源 IP**：api 只採信 `CRX_NGINX_IP` 這一個位址送來的 `X-Real-IP`（nginx 每次都覆寫此標頭），其他來源帶的 `X-Forwarded-For`、`X-Real-IP`、`Forwarded` 一律忽略。不信任整個 crx_ingress 網段，因為主機是經由該網段的閘道位址連進容器的。

## pre-commit

```bash
uvx pre-commit install
uvx pre-commit run --all-files
```

包含 ruff（check、format）與 gitleaks。

## CI 與版本發布

- `.github/workflows/ci.yml`：後端 ruff / mypy / pytest、前端 lint / test（Vitest）/ build、Compose 設定驗證、gitleaks。
- `.github/workflows/release-please.yml`：合併到 main 後由 release-please 依 Conventional Commits 開 Release PR，產生 `CHANGELOG.md` 並更新版本號。請勿手動修改 `CHANGELOG.md`。
- release-please 需要在 repo Settings → Actions → General 勾選「Allow GitHub Actions to create and approve pull requests」。

## 貢獻規範

- 每個里程碑開 `feat/<里程碑>` 分支，經 PR 合併，不直接推 main。
- Commit 與 PR 標題採 Conventional Commits，說明用繁體中文。
- 不 commit `.env`、`deploy/secrets/`、`lab/inventory.yaml`、任何金鑰、憑證私鑰或密碼。
- 文件索引見 [docs/README.md](docs/README.md)。Claude Code 的共用權限、規則與 Skills 在 `.claude/`（個人設定 `.claude/settings.local.json` 不進版控）。
