# 實作決策紀錄

記錄實作過程中，設計文件沒有寫明、需要選定做法的事項。

權威順序（見文末「治理決策（2026-12-02）」D4）：

1. 原始設計 v5 是系統設計基準。
2. 專案負責人正式核准的後續決策，在其適用範圍內優先於原始設計的舊文字。
3. 尚未核准或互相矛盾的事項，暫停相關實作並提出確認。
4. Repository 現況不自動等於正式規格。

[design.md](design.md) 是原始設計的匯出副本（目前為 v4），repo 內不直接修改，正式核准後經匯出程序更新。本文件標 ★ 的項目屬設計面的變更或補充，分類與同步狀態見 D4 的「★ 項目分類」。

## M0 專案骨架（2026-11-24）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| Docker 網段來源 | 三個網路的網段分別由 `CRX_INGRESS_SUBNET`、`CRX_INTERNAL_SUBNET`、`CRX_EGRESS_SUBNET` 設定，Compose 內以 `${VAR:?}` 設為必填、不給預設值；預設值只寫在 `deploy/.env.example` | 遵守「網段不寫死在程式裡，一律讀 .env」；Compose 無法從一個 /24 自動切出 /27，所以拆成三個變數。另保留 `CRX_DOCKER_NETWORK` 記錄整體 /24，供日後 crx-docker 使用。M3 起多一個 `CRX_EDGE_SUBNET`（見「M3 網路隔離：api 不連外」） |
| docker0 網段 | 不由 Compose 管理 | docker0 由 Docker daemon 的 `bip` 設定，屬主機層級，日後由 crx-docker 套用 |
| 資料庫遷移 | 一次性 `migrate` 容器執行 `alembic upgrade head`；api、worker、scheduler 等它成功結束才啟動 | 對應 design.md「容器與 Docker 網路」的 migrate 容器；避免多個容器同時遷移 |
| Scheduler | 用 APScheduler（AsyncIOScheduler），獨立容器、只跑一份 | 依 design.md「系統與元件清單」；工作本身之後交給 arq worker 執行 |
| 開發用 TLS 憑證 | nginx 首次啟動時，若 `nginx_tls` volume 內沒有憑證，自動產生自簽憑證（EC P-256，CN=localhost） | repo 內不放任何私鑰；正式環境改掛入正式憑證 |
| 轉發標頭信任範圍 | ~~api 用 uvicorn `--forwarded-allow-ips=${CRX_INGRESS_SUBNET}`~~（M1a 起改由 app 判斷，見下方「來源 IP 判定」）；nginx 覆寫（不附加）X-Forwarded-For 與 X-Real-IP | 對應 design.md「來源 IP 判定」：只信任 crx_ingress 上 nginx 的轉發標頭 |
| 設定傳遞 | Compose 以 `environment:` 插值傳入，不用 `env_file:` | 可用 `--env-file` 指定任意檔案啟動，也避免把 .env 內所有變數都塞進每個容器 |
| 版本號來源 | release-please `simple` 類型，manifest 起始 `0.0.0`、`initial-version: 0.1.0`（尚無 release tag 時，首版預設為 1.0.0）、`bump-minor-pre-major: true`；以 generic 標記同步 `backend/app/__init__.py` 的 `__version__`（/health 回傳此版本） | 前後端與映像共用一個系統版本號；`pyproject.toml` 與 `package.json` 的版本不對外使用，維持 0.0.0 |
| /health | 只做 liveness，不檢查資料庫與佇列 | 容器健康檢查與測試都不依賴外部服務；readiness 檢查之後再加 |

## M1a 帳號與權限（2026-11-25）

> M1a 是正式 Milestone M1 的 Repository 實作細分（PR #5），不是獨立的 Milestone（治理決策 D1）。

範圍：tenant → site 兩層、RBAC、本機登入 + TOTP、帳號信任 IP、audit_log。外部身分登入（SAML / OIDC）只預留結構，於 M1c 實作。

### 身分與登入

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 登入流程架構 | 拆成「主要驗證 provider」（`app/auth/providers/`，本次只有 local）加上共用後段 `app/auth/login_flow.py`：帳號狀態 → 信任 IP → 主要驗證結果 → TOTP 政策 → 建立 session → 稽核 | design.md「登入流程做成可擴充的 provider 介面」；M1c 只需新增 saml / oidc provider 與回呼路由，所有 provider 共用同一套規則 |
| 緊急本機帳號 | 系統管理員永遠可用 local provider 登入（密碼 + TOTP）；M1c 不得提供關閉選項 | design.md「緊急帳號…不可關閉」 |
| 預留 SSO 結構 | 建立 `user_identity`（`provider_type`、`provider_id` 可空、`subject`、`email`、`last_login_at`；`(provider_type, provider_id, subject)` 以 `NULLS NOT DISTINCT` 唯一）；`app_user` 加 `email`（citext，可空；同 tenant 內、平台帳號間各自唯一）；`password_hash` 可空（純 SSO 帳號） | `tenant_idp` 與 `provider_id` 的外鍵留到 M1c |
| 失敗回應 | 所有登入失敗都回同一個 401 `login_failed`；真正原因只寫入稽核 | design.md「畫面只顯示登入失敗，不透露原因」 |
| 時間差 | 每次登入嘗試都跑一次 argon2：未知帳號、停用、鎖定、來源 IP 不符時對 dummy hash 驗證 | 回應時間不洩漏是哪一項檢查失敗 |
| 鎖定 | 密碼或 TOTP 連續錯誤 5 次鎖 15 分鐘（~~`CRX_LOGIN_MAX_FAILURES`、`CRX_LOGIN_LOCKOUT_MINUTES`~~，M1d 起改由密碼政策決定），寫稽核 `account.locked` | 防暴力破解 |
| 信任 IP 被拒不計次 | 因來源不在信任清單而被拒的登入**不累加** `failed_login_count`、不觸發鎖定，只寫稽核 | 避免外部來源故意輸錯把帳號鎖住 |
| TOTP | RFC 6238（30 秒、6 位數、SHA-1），容許前後各 1 個時間步；記錄最後使用的時間步，同一組碼不能重用；兩段式登入的 challenge 5 分鐘有效、綁定來源 IP | 與一般驗證器 App 相容；防重放 |
| `require_admin_totp` | 適用 **system_admin、tenant_admin、site_admin**；開啟後未綁 TOTP 的管理員登入只拿到「限綁定 TOTP」的受限 session，且不能自行停用 TOTP | design.md「管理員強制 TOTP」；operator / readonly / auditor 不受此政策影響 |
| 必須改密碼 | 管理員建立或重設的密碼一律標 `must_change_password`；改完前 session 只能改密碼 | 初始密碼經人轉交 |
| 密碼政策 | argon2id（argon2-cffi 預設參數），~~12–1024 字元~~（M1d 起最短長度由密碼政策決定，1024 字元上限不變）；參數升級時登入成功即重新雜湊 | 上限避免超長輸入拖慢雜湊 |
| 敏感動作重新驗證 | `POST /api/auth/reauth` 以 TOTP 更新 session 的 `totp_verified_at`；`require_recent_totp()` 依賴（預設 5 分鐘內）供之後下載私鑰等使用 | design.md「下載私鑰、檢視設備帳密需重新驗證 TOTP」 |
| 首位系統管理員 | CLI `python -m app.cli create-admin`；不提供未登入即可建立管理員的網頁流程 | 避免初始化頁面被搶先使用 |

### Session 與 Cookie

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| Session 儲存 | 伺服器端 session 存 PostgreSQL（`user_session`），cookie 只帶不透明隨機 token，資料庫只存 SHA-256；閒置 30 分鐘、絕對 12 小時 | 可即時撤銷（JWT 做不到），也可稽核 |
| Cookie 屬性集中 | `app/auth/cookies.py` 的 `CookiePolicy` 是唯一設定 / 清除 cookie 的地方；session cookie：HttpOnly、Secure、SameSite=Strict、Path=/api；CSRF cookie：非 HttpOnly、Path=/ | M1c 的 SAML 回呼可能需要 `SameSite=Lax`，只需改 `CRX_SESSION_COOKIE_SAMESITE` |
| CSRF | session 建立時一併產生 CSRF token（資料庫存 hash），所有非 GET 請求必須以 `X-CSRF-Token` 標頭送回；不符寫稽核 `security.csrf_rejected` | 即使改用 Lax 仍有保護 |
| 撤銷所有 session | 停用帳號、本人改密碼、管理員重設密碼、角色新增 / 移除、重設 TOTP、CLI 清空信任 IP 時，撤銷該帳號**所有** session（本人改密碼時含目前這個） | 權限或憑證改變後，舊 session 不應沿用 |
| 停用的解讀 | design.md「停用：平台端停用優先，已登入的工作階段依逾時結束」解讀為：**IdP 端**停用時平台無從得知，session 依逾時結束；**平台端**停用帳號則立即撤銷所有 session | 平台能做到立即撤銷就不該等逾時 |
| 每次請求檢查 | 驗證 session → 帳號啟用 → 來源 IP 在信任清單內（不符即撤銷 session 並寫稽核 `session.ip_rejected`）→ CSRF | design.md「已登入的工作階段每次請求也檢查，來源不符就登出」 |

### 來源 IP 判定

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 由 app 判斷 | uvicorn 改 `--no-proxy-headers`；`app/auth/client_ip.py` 只在 TCP 對端屬於 `CRX_TRUSTED_PROXIES` 時採用 nginx 設定的 `X-Real-IP`，其他來源的 `X-Forwarded-For` / `X-Real-IP` / `Forwarded` 一律忽略；標頭不合法時用對端位址 | 判斷只在一處，可用測試證明偽造標頭無效 |
| 只信任 nginx 一個位址 | nginx 在 crx_ingress 上用固定位址 `CRX_NGINX_IP`（預設 10.77.77.62），`CRX_TRUSTED_PROXIES` 只設這個位址，而非整個 crx_ingress 網段 | 實測發現主機經由 crx_ingress 的閘道位址（10.77.77.33）可直接連到 api；若信任整個網段，主機上的程式可直連 api 並偽造 `X-Real-IP` |
| IPv4-mapped IPv6 | `::ffff:a.b.c.d` 一律正規化為 IPv4 再比對 | 避免同一來源因表示法不同而比對失敗 |
| Cloudflare | `CF-Connecting-IP`（模式 B、C）留到模式 B 里程碑，屆時在 nginx 以 realip 模組處理 | 本里程碑只有模式 A |

### 租戶隔離與 RBAC

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 權限定義 | 角色 → 權限對照表寫在程式（`app/auth/rbac.py`），不放資料庫；先定義之後才會用到的 `cert.*`、`push.execute` | 每次修改都經 code review 與測試（`test_rbac.py` 逐格比對） |
| 範圍語意 | 平台指派（tenant 為 NULL）＝全部；tenant 指派＝該 tenant 全部；site 指派＝該 site，以及其 tenant 層級的唯讀資訊 | design.md「依客戶 / Site 指派」 |
| site_admin 不管理帳號 | 帳號與角色只由 system_admin、tenant_admin 管理 | design.md 未明寫；Site 管理員管的是 Site 內的憑證與目標 |
| 稽核員 | 平台稽核員看全部，tenant 稽核員看自己 tenant 的紀錄；沒有其他讀取權限 | design.md「稽核員只看稽核紀錄」 |
| 查詢過濾 | 所有 tenant 相關查詢都經 `Principal.tenant_filter()` / `site_filter()`；路由不得直接 `select()` 業務資料表而不加過濾（code review 規則） | 先用程式層過濾，暫不使用 PostgreSQL RLS（連線池需每筆交易設定 session 變數，複雜度高；日後可再加為縱深防禦） |
| 跨租戶回應 | 範圍外的物件一律回 404（與不存在相同）；範圍內但權限不足回 403；指派角色時「site 不存在」與「site 屬於別的 tenant」回同一個錯誤碼 | 不洩漏其他客戶物件是否存在 |
| role_assignment 雙重保護 | 指派的 tenant 一律等於帳號的 tenant（API 不讓呼叫端指定）。資料庫：① CHECK 依角色限制範圍；② 複合外鍵 `(site_id, tenant_id) → site(id, tenant_id)`；③ trigger 要求 `tenant_id` 等於帳號的 tenant；④ trigger 禁止變更 `app_user.tenant_id`。程式：`validate_assignment_scope()` 做同樣檢查並回 422 | 即使程式有漏洞，平台帳號也拿不到 tenant 角色、tenant 帳號也拿不到 system_admin |
| 最後一個系統管理員 | 停用、移除 system_admin 角色、刪除帳號前，以 advisory lock 序列化後確認仍有其他啟用中的 system_admin，否則 409 `last_system_admin`；另外不能停用或刪除自己 | 兩位管理員同時互相降級時只會成功一個 |
| `require_admin_trusted_ip` | 開啟前檢查所有啟用中的系統管理員都已有信任 IP；開啟後系統管理員的清單不可清空，也不能把 system_admin 指派給沒有清單的帳號 | design.md「系統設定可要求系統管理員帳號必須設定信任 IP」，且避免開啟當下鎖住管理員 |
| 信任 IP 驗證 | 單一 IP 或 CIDR，主機位元必須為 0（`10.0.0.5/24` 拒絕）；不可重複；筆數上限預設 10（系統設定可調 1–100）；修改自己的清單且新清單不含目前來源時回 409，需帶 `confirm_lockout` | 避免含糊的網段寫法與自己鎖住自己 |
| 信任 IP 自行修改 | 帳號旗標 `can_edit_own_trusted_ips`（預設關）；有 `trusted_ip.manage` 權限者也可改自己的 | design.md「一般使用者可否自行修改為可勾選的權限」 |

### 稽核 Log

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 防竊改 | 每筆存前一筆雜湊與 `sha256(prev_hash \| 本筆標準化 JSON)`；寫入以 advisory lock 序列化；trigger 拒絕 UPDATE / DELETE / TRUNCATE；`python -m app.cli audit verify` 驗證整條鏈 | design.md「只增不改，每筆帶前一筆雜湊」 |
| 成功與失敗都寫 | `Auditor.action()`：成功時與業務變更同一交易寫入；任何例外（含權限不足、驗證失敗、找不到物件）先 rollback，再以**獨立交易**寫失敗紀錄 | 失敗紀錄不會跟著 rollback 消失 |
| 不記敏感資料 | `details` 寫入前依鍵名遮蔽（password、secret、token、code、otp、key… 等字詞）；`reason` 只寫錯誤碼，不寫例外原文 | 例外訊息可能帶有輸入值 |
| 讀取不稽核 | 一般 GET 查詢不寫稽核；之後的私鑰下載、檢測等會另外記錄。**例外（M1b 起）**：稽核 Log 本身的匯出一律記錄 `audit.export`，查詢依系統設定 `audit_log_read_access` 記錄 `audit.read`，見下方「M1b 稽核存取紀錄」 | 避免稽核量被瀏覽操作淹沒；design.md 的稽核類別不含一般瀏覽 |
| 稽核資料表無外鍵 | `audit_log` 的 tenant、site、使用者欄位不設外鍵 | 稽核紀錄要比它提到的物件活得久 |
| 追蹤編號 | 每個請求產生 `trace_id`，寫入稽核並以 `X-Trace-Id` 回應標頭回傳 | design.md「稽核 Log 與作業 Log 以同一個追蹤編號串起來」 |

### Vault、資料庫與測試

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| Vault 格式 | `app/vault`：每筆隨機 DEK（AES-256-GCM）加密內容，DEK 再由主金鑰（AES-256-GCM）包起來；blob 帶 magic、版本、主金鑰 ID（主金鑰 SHA-256 前 8 bytes）；呼叫端給的用途字串（如 `user.totp:<id>`）綁進兩層的 AAD | 密文被搬到別的欄位或帳號就解不開；金鑰 ID 讓日後可輪替主金鑰 |
| 主金鑰位置 | 檔案 `deploy/secrets/master.key`（base64 的 32 bytes），以 Compose secret 掛到 api、worker 的 `/run/secrets/crx_master_key`（`CRX_MASTER_KEY_FILE`）；設定了但讀不到時 api 啟動失敗 | design.md「主金鑰不放資料庫」；HashiCorp Vault / HSM 留待之後 |
| 主鍵 | PostgreSQL 18 `uuidv7()` | 依時間排序、不可列舉 |
| 列舉欄位 | VARCHAR + CHECK，不用 PostgreSQL 原生 enum | 新增值不需 `ALTER TYPE` |
| 帳號名稱 | citext，全系統唯一、不分大小寫 | 避免 `Admin` / `admin` 兩個帳號 |
| 測試資料庫 | 以 Docker SDK 啟動 `postgres:18`（只綁 127.0.0.1、不掛 docker.sock），遷移後的資料庫當範本，每個測試 `CREATE DATABASE … TEMPLATE` 一份；可用 `CRX_TEST_DATABASE_URL` 改用既有伺服器 | 稽核的失敗紀錄走獨立交易、且資料表禁止刪除，無法用「交易 rollback」隔離測試；同時測到 Alembic 遷移。不用 testcontainers，因為它無法只綁 loopback，且預設的 Ryuk 會掛 docker.sock |
| 前端範圍 | 本次只做登入（密碼 → TOTP）、TOTP 綁定、我的帳號（改密碼、TOTP、自己的信任 IP）；QR Code 在瀏覽器本地產生 | 客戶 / Site / 使用者 / 稽核管理畫面留到下一個里程碑（M1b 已完成） |

### 延後項目

- ~~**SAML / OIDC 與 `tenant_idp` 於 M1c**（含 xmlsec、回呼網址、email 網域綁定、首次登入自動建立帳號）~~（M1c 完成）
- API token（design.md「API token 同樣套用所屬帳號的清單」）
- LDAP / AD
- 同一帳號短時間內多次因來源不符被拒時開事件通知（等 incident 模組）
- Cloudflare `CF-Connecting-IP`（模式 B）
- ~~稽核 Log 的 CSV 匯出~~（M1b 完成）、Syslog / CEF 外送、保存期限與歸檔
- ~~客戶 / Site / 使用者 / 稽核的管理畫面~~（M1b 完成）

## M1b 管理畫面（2026-11-26）

範圍：客戶（tenant）、Site、使用者與角色指派、管理他人的帳號信任 IP、稽核 Log 查詢（篩選、匯出 CSV）的管理畫面，依 RBAC 控制可見範圍與可用操作；稽核 Log 的存取紀錄。外部身分登入仍在 M1c。

> 以下「稽核存取紀錄」、「系統設定」、「CSV 匯出」三節屬設計面的變更，需同步回設計文件（design.md 為外部設計文件的匯出副本，repo 內不直接修改）。

### 稽核存取紀錄

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 匯出 | 每次匯出一律寫 `audit.export`（成功 / 失敗），`details` 含篩選條件與筆數；不提供關閉 | 匯出是把資料整批帶出系統 |
| 查詢 | 系統設定 `audit_log_read_access`（預設開啟）開啟時，查詢稽核 Log 寫 `audit.read`，`details` 含篩選條件與 `filter_hash`；因無 `audit.read` 權限被拒時寫失敗紀錄 | 誰看過稽核紀錄本身也是稽核對象；可視環境關閉以減少量 |
| 去重 | 同一使用者、同一組篩選條件（不含 `before_id`、`limit`，取標準化 JSON 的 SHA-256）5 分鐘內只記一筆成功紀錄；以稽核鏈的 advisory lock 保護「先查再寫」，多個 API 實例也不會重複；失敗紀錄不去重 | 翻頁不應每頁一筆；判斷只用資料庫，不依賴 Valkey |
| 紀錄歸屬 | `tenant_id` 為執行者的 tenant（平台帳號為 NULL） | tenant 稽核員看得到自己 tenant 內誰查過稽核 Log |
| 預設隱藏 | 查詢與匯出預設排除 `audit.read`、`audit.export`；`include_access_logs=true` 或 `action` 直接指定其中之一時才顯示；畫面提供「顯示稽核存取紀錄」切換 | 避免存取紀錄淹沒一般操作紀錄 |
| 設定權限 | 只有 system_admin（`settings.manage`）能變更；開關本身由既有的 `settings.update` 寫入修改前後差異（成功與被拒都記錄） | 稽核員或客戶管理員不能自行關閉對自己的監督 |
| 其他讀取 | 維持不稽核（見 M1a「讀取不稽核」） | 只有稽核 Log 是例外 |

### 系統設定

| 鍵 | 預設 | 說明 |
| --- | --- | --- |
| `audit_log_read_access` | `true` | 查詢稽核 Log 時寫 `audit.read`（匯出不受影響） |
| `public_email_domains` | gmail.com、outlook.com 等 22 個（見「介面修正」的「公用信箱網域」） | 不可設為外部帳號來源允許網域的公用信箱網域（2026-11-29 新增） |
| `cert_import_*`、`cert_rsa_max_bits`、`cert_pbkdf2_max_iterations`、`cert_scrypt_*`、`cert_password_max_length` | 見「M2 WP-2」的「匯入上限」 | 憑證匯入與解析的上限，9 個，有合法範圍（2026-12-04 新增） |

### CSV 匯出

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 端點 | `GET /api/audit-logs/export.csv`，篩選條件與查詢相同（含 tenant 過濾） | 畫面「匯出」用目前畫面上的篩選條件 |
| 欄位 | `id, ts, tenant_id, tenant_name, site_id, site_name, actor_user_id, actor_label, source_ip, action, object_type, object_id, result, reason, trace_id, details, prev_hash, hash`；由舊到新排序 | 含雜湊欄位，可作為清除舊紀錄前的歸檔並離線驗證 |
| 格式 | UTF-8 加 BOM、CRLF 換行；時間為 ISO 8601 UTC；`details` 為 JSON 字串；以 `= + - @ Tab CR` 開頭的儲存格前加 `'` | Excel 可直接開啟中文；防止 CSV 公式注入 |
| 一致性 | 先取 `max(id)` 為快照，筆數與輸出都限 `id <= 快照`；稽核紀錄寫入並 commit 後，以新的 DB session 串流輸出 | 紀錄的筆數與檔案內容一致；匯出自己的紀錄不會出現在檔案內 |
| 上限 | `CRX_AUDIT_EXPORT_MAX_ROWS`（預設 100000）；超過回 422 `export_too_large`（並寫失敗紀錄），需縮小篩選範圍 | 避免一次匯出拖垮 API |
| 名稱欄位 | `tenant_name`、`site_name` 為匯出當下的名稱（外部聯結，物件已刪除則為空），不在雜湊範圍內 | 稽核紀錄不設外鍵（M1a），名稱只是方便閱讀 |

### API 與畫面

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 稽核篩選 | 新增 `site_id`、`object_type`、`object_id`、`trace_id`、`action_prefix`（類別，如 `user.`）、`actor`（執行者名稱前綴，不分大小寫，萬用字元會跳脫）；查詢結果附上 `tenant_name`、`site_name` | `actor` 比對紀錄上的名稱，已刪除的帳號也查得到 |
| 稽核篩選選項 | `GET /api/audit-logs/scopes` 依 `audit.read` 範圍回傳可篩選的客戶與 Site 名稱 | 稽核員沒有 `tenant.read`；名稱本來就會出現在其可見的稽核紀錄中 |
| 使用者清單 | `GET /api/users` 新增 `q`（帳號、顯示名稱、Email 部分比對）、`is_active`、`platform`（只列平台帳號），每筆附角色指派（一次查詢取得） | 清單直接顯示角色，不必逐筆查詢 |
| 前端權限判斷 | `/api/me` 每筆指派附 `permissions`；前端 `src/auth/permissions.ts` 依同樣的範圍語意判斷選單與按鈕是否顯示，不複製角色權限表；路由 `meta.permission` 不符時導向 403 頁 | 權限表只維護在後端一處；畫面隱藏只是便利，實際權限一律由後端檢查 |
| 自己的帳號 | 使用者詳細頁對自己不提供重設密碼 / TOTP、停用、刪除（改到「我的帳號」） | 管理端重設會撤銷所有登入，包含自己目前的工作階段 |
| 重設他人 TOTP | 沿用 M1a：撤銷該帳號所有 session（`totp_reset`）並寫 `totp.reset`；M1b 補上成功與各種被拒情境的稽核測試 | 與停用、重設密碼一致 |
| 前端測試 | Vitest（happy-dom），CI 加跑 `npm run test`；不採用 `@vue/test-utils`（其相依套件有已知弱點），流程邏輯抽成 composable 測試 | 不引入有已知弱點的開發相依套件 |

## M1e 介面風格（2026-11-26）

範圍：依 `docs/ui/`（設計規範 v1.2）實作介面風格，既有畫面全部套用，不改功能。唯一的後端變更是個人偏好的儲存。

依手動驗證回饋調整字級、輸入框框線與主要按鈕文字色（設計規範升為 v1.3，見 `docs/ui/README.md`）。

> 以下「個人偏好」一節屬設計面的變更（新 API、稽核規則的例外），需同步回設計文件。

### 個人偏好

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 內容 | `theme`：`system`（預設）/ `dark` / `light`；`table_density`：`compact`（預設，列高 32px）/ `comfortable`（40px） | 規範 README「實作」第 3 點、DataTable.md |
| 存放 | `app_user.preferences`（JSONB，預設 `{}`，migration 0002）；讀取時以 schema 驗證，未知鍵忽略、不合法的值退回預設 | 之後新增偏好項目不必再改資料表 |
| API | `GET /api/me` 回傳 `preferences`；`PATCH /api/me/preferences` 部分更新，只能改自己，未知欄位或不合法的值回 422；沿用既有 CSRF 檢查；限制狀態（待設定 TOTP、須改密碼）也可修改 | 偏好不涉及權限；登入後立即可用 |
| **不寫稽核 Log** | 偏好變更不寫 `audit_log`。這是 CLAUDE.md「所有動作不論成功失敗都寫 audit_log」的明確例外，範圍只限介面偏好 | 偏好是顯示設定，不是安全事件；每次切換主題都記錄只會淹沒真正需要追查的紀錄。CSRF 被拒仍由既有的 `security.csrf_rejected` 記錄 |
| ~~未登入~~ | ~~存在 localStorage（`crx.theme`、`crx.tableDensity`）；登入後以帳號設定為準並同步回 localStorage，登出後沿用最後的選擇~~ 由 M1d「登入頁主題」取代：登入頁的切換只是預覽，不再寫入 localStorage | 登入頁也能用使用者的主題，首次繪製不閃爍 |

### 實作

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| Tokens | `frontend/scripts/gen-tokens.ts`（`npm run tokens`）由 `docs/ui/tokens.json` 產生 `src/styles/tokens.css`（`:root` 共用值 + `[data-theme]` 兩組）、`src/theme/tokens.ts`，並複製 `docs/ui/components.css`；產物 commit，`scripts/tokens.spec.ts` 檢查與 `docs/ui` 一致 | Docker build context 排除 `docs/`；單一來源，漂移時 CI 失敗 |
| Naive UI | `src/theme/naive.ts` 依 tokens 產生深淺兩份 `themeOverrides`（用實際色碼，Naive UI 會在執行期計算 hover 等衍生色，不能用 CSS 變數）；`index.html` 放 `naive-ui-style` meta，讓 app 的 CSS 排在 Naive UI 之後 | 規範 README「實作」第 2 點 |
| 選中狀態 | 主要色底上的選中狀態一律用 `on-primary`（Radio 按鈕、Checkbox 勾號、DatePicker 選中日期、可選 Tag、Steps 進行中指示）；`src/theme/naive.spec.ts` 檢查對比 ≥ 4.5:1 | 與主要按鈕一致；Naive UI 深色主題預設用深色底色當文字，在紫色底上看不清 |
| 表格密度 | 以 `<html data-density>` 切換 `--crx-row-height`，套在 Naive UI 表格儲存格的 `height`（border-box）；表格內按鈕用 `tiny`（22px）維持列高 | 密度與主題無關，不必重建 themeOverrides |
| 字型 | `@fontsource/noto-sans-tc`（400 / 600 / 700）、`@fontsource/jetbrains-mono`（400 / 600），授權 OFL-1.1；Vite 打包進 dist，不連外部 CDN | 正式 appliance 離線。字型以 `unicode-range` 切片，瀏覽器只下載用到的部分；dist 約 19 MB，其中約一半是舊瀏覽器用的 `.woff` 備援 |
| 圖示 | `@vicons/tabler`（MIT），全站只用這一套；以 CSS 把線寬調成 1.5px | 規範建議的兩套之一；outline 線條風格、圖示齊全；每個圖示是獨立的 Vue 元件，個別 import 可 tree-shake |
| 品牌圖檔 | `docs/ui/assets/certrobox-mark.png` 去除透明邊後縮成 128px 高（約 25 KB），放在 `frontend/src/assets/brand/`；文字標誌用文字排版；favicon 待設計師提供 SVG 後再換 | Docker build 讀不到 `docs/`；原圖 450 KB 對頂欄 24px 太大 |
| 版面 | 頂欄、側欄為玻璃（`glass-fill` + blur）；側欄 220px、收合 64px 只顯示圖示，選取項目 `bg-200` 底加左側 2px `accent`；手機寬度預設收合；登入頁不顯示頂欄，改為大尺寸標誌 + 標語 + 主題切換。（收合按鈕的位置、整頁捲動與 sticky 側欄由「介面修正（2026-11-29）」的「整頁版面與側欄」補充） | 規範「版面」 |
| 首頁 KPI | 既有的系統狀態改為 KPI 磚（API 狀態、版本、最後檢查時間），不新增資料 | KPI 磚先有實際用處，Dashboard 里程碑再加憑證指標 |

### 狀態對應

| 畫面 | 值 → 狀態 |
| --- | --- |
| 首頁 API 狀態 | 正常 → `valid`、檢查中 → `running`、無法連線 → `critical` |
| 稽核結果 | 成功 → `valid`、失敗 → `urgent`（橘）；紅色保留給推送 / 回滾失敗這類需要立刻處理的事 |
| 使用者 | 啟用 → `valid`、停用 → `unknown`、鎖定 → `urgent`、須變更密碼 → `soon`；清單每列只放一個主狀態（停用 > 鎖定 > 啟用） |
| TOTP | 已啟用 → `valid`、未啟用 → `unknown` |

角色、「本人」等非狀態的標籤維持中性 tag。

## M1d 密碼政策（2026-11-26）

範圍：design.md「密碼政策」——`password_policy`、`password_history`、政策管理畫面、套用層級、改密碼與重設時的檢查、到期與提醒、鎖定規則改由政策決定、重設時自動產生密碼。另含稽核 Log 表格與 CSV 匯出的欄位設定（共用元件）。

> 以下標 ★ 的項目屬於設計面的變更或補充，需同步回設計文件：tenant 政策的下限、登入時檢查現有密碼、CSV 欄位可選（M1b 原為固定 18 欄）、表格欄位偏好、畫面用語「密碼規則」、規則項目 `check_username` / `require_totp`、複製規則、複製使用者、解鎖、登入頁主題。

### 用語（2026-11-27）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 密碼規則 | 畫面上「密碼政策」一律改稱「密碼規則」，每一組設定稱「規則」（新增規則、編輯規則、複製規則、指定規則、適用的規則、比系統預設寬鬆的規則…），錯誤訊息與稽核顯示文字一併調整；en 為 Password rules。程式內部命名不變（`password_policy`、`password_policy.manage`、`/api/password-policies`、稽核動作名稱） | 使用者確認；避免只改顯示文字卻牽動 API、權限與既有稽核紀錄 |
| ★ 兩階段認證 | 全站「兩步驟驗證」改為「兩階段認證」；en 為 Two-factor authentication。指系統設定的文字（如「依系統政策」）改為「依系統設定」，避免與密碼規則混淆 | 使用者確認 |
| 本文件 | 本節以下沿用「政策」一詞指 `password_policy` 資料，與程式命名一致 | 與程式對照方便 |

### 政策與套用

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 資料表 | `password_policy`：`tenant_id`（NULL＝系統層級，CASCADE）、名稱（同層級唯一）、各項規則、`is_default`（partial unique index，每層級最多一個預設）；各項範圍由 CHECK 限制（最短 8–128、各類字元 0–32 且加總 ≤ 最短長度、有效 0–3650 天、提醒 0–90 天且小於有效天數、歷史 0–24、鎖定 1–100 次 / 1–1440 分鐘）。`app_user` 加 `password_policy_id`（RESTRICT）、`password_changed_at` | design.md 資料模型 |
| 系統預設 | migration 0003 建立「predefined-pwd-rule」，說明「依據 NIST SP 800-63B」（12 / 不要求字元組成 / 不限期限 / 歷史 0 / 5 次鎖 15 分鐘 / 檢查弱密碼 / 不可含帳號名稱 / 不強制 TOTP）。系統預設只能改由另一個系統政策取代（409 `system_default_required`），不可刪除 | 永遠有一組政策可套用；名稱改為中性的識別名稱（使用者確認），依據寫在說明欄 |
| 說明欄 | `password_policy.description`（可空，最多 1000 字）；清單在名稱下方顯示；PATCH 傳 `""` 清除 | 讓管理員記下規則的用途或依據 |
| 修改 migration 0003 | 0003 尚未合併，直接修改（加 `description`、`check_username`、`require_totp`，種子改名），不另開 0004。已套用舊版 0003 的開發機資料庫：先 `docker compose -f deploy/docker-compose.yml build`，再 `docker compose -f deploy/docker-compose.yml run --rm migrate alembic downgrade 0002`，然後 `docker compose -f deploy/docker-compose.yml up -d`（`migrate` 會重新套用到最新；會清掉密碼規則、密碼歷史與帳號的規則指定，帳號、角色、稽核紀錄保留），或 `down -v` 整個重建。正式資料沒有套用過 0003，不涉及 downgrade | 合併前保持一個 migration；開發資料可拋棄 |
| 套用順序 | 帳號 `password_policy_id` → 客戶預設 → 系統預設 | design.md「越細的優先」 |
| 可指定的政策 | 帳號只能使用系統政策或自己客戶的政策：API 檢查（別的客戶的政策與不存在的政策回同一個 422 `policy_not_available`），DB trigger 再擋一次；政策的 `tenant_id` 不可變更（trigger） | 跨租戶不可見；也因此刪除客戶時，政策的 CASCADE 不會被其他客戶或平台帳號的 RESTRICT 卡住 |
| 權限 | 新增 `password_policy.manage`，給 system_admin 與 tenant_admin。系統政策只有平台範圍能改；tenant_admin 看得到系統政策（唯讀）並可指派給自己客戶的帳號；其他客戶的政策一律 404 | 客戶管理員管自己的政策 |
| ★ tenant 政策下限 | 非平台範圍的呼叫者建立、修改的政策，每一項都不得比目前的系統預設寬鬆（最短長度、各類字元、歷史筆數不可更小；有效天數在系統預設有期限時必須介於 1 到系統值；鎖定次數不可更多、鎖定時間不可更短；系統預設開啟弱密碼檢查、不可含帳號名稱、強制 TOTP 時，客戶政策不可關閉），違反回 422 `policy_below_system_default` 並列出欄位。指派比系統預設寬鬆的系統政策也一樣被擋。system_admin 不受此限 | 客戶管理員不能放寬平台的最低要求 |
| ★ 下限在執行時也成立 | 系統預設之後調嚴，既有的客戶政策不會被改寫，但檢查密碼、計算到期、鎖定時逐項取客戶政策與系統預設中較嚴的值（到期提醒會縮到有效天數 −1）；清單、編輯畫面、使用者詳細頁顯示「比系統預設寬鬆」 | 調嚴系統預設立即生效，不必逐一修改客戶政策 |
| SSO 帳號 | （M1c 起改依 `account_type` 判斷，見「M1c 本機帳號與外部帳號」）沒有本機密碼（`password_hash` 為 NULL）即為 SSO 帳號，不套用密碼政策（不檢查、不到期、不檢查合規）；TOTP 連錯的鎖定沿用系統預設政策的鎖定規則 | design.md「SSO 帳號不套用」 |
| 稽核 | `password_policy.create/update/delete`（含修改前後差異與被拒原因）、`user.password_policy_assign`、`password.expired`、`password.noncompliant`。`details` 中名稱含 `password` 的鍵會被稽核遮蔽（M1a），因此用 `require_change`、`changed_at` 這類鍵名 | design.md「政策變更、套用、密碼到期都寫稽核」 |

### 密碼檢查

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 檢查項目 | 長度（1024 上限不變）、各類字元（符號＝ASCII 標點）、不可含帳號名稱（★ 規則項目 `check_username`，預設開啟；不分大小寫；帳號含 `@` 時也檢查前半段；3 字元以下的帳號不檢查）、弱密碼清單（不分大小寫）、密碼歷史。一次回傳所有違規：422 `{"code": "password_policy_violation", "violations": [...]}`，稽核只記代碼 | 使用者一次看到全部要改的地方 |
| 弱密碼清單 | SecLists 固定 commit 的 `100k-most-used-passwords-NCSC.txt`（MIT），篩掉 8 字元以下、轉小寫去重後 gzip 內建於 `app/auth/data/`；來源、commit、SHA-256 記在同目錄 README | 離線 appliance 也能檢查；原本計畫的 `10-million-password-list-top-100000.txt` 在該 commit 已不存在 |
| 密碼歷史 | `password_history` 存含目前密碼在內最近 N 筆 argon2 雜湊，每次設定密碼後只保留 N 筆（N=0 全刪）；比對在 thread 執行，不阻塞 event loop。管理員重設也檢查歷史 | design.md「只存 argon2 雜湊」 |
| 套用時機 | 改密碼、管理員重設、建立帳號、CLI `create-admin`（系統預設）都依有效政策檢查 | 「改密碼與重設時的檢查」 |
| 前端提示 | 輸入時即時顯示瀏覽器能判斷的規則（長度、字元組成、帳號名稱），規則與後端相同；弱密碼與歷史只由後端判斷 | 提示只是方便，後端才是權威 |

### 到期、合規與鎖定

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 到期計算 | 到期日 = `password_changed_at` + 有效天數；依新規則已過期者，下次登入時須先改密碼。migration 把既有帳號的 `password_changed_at` 設為升級當下，升級本身不會讓任何人到期 | 使用者確認；design.md「下次改密碼或到期時才套用」 |
| 到期時的處理 | 本機登入成功（含 TOTP）後若已到期：設 `must_change_password`，session 受限到改完密碼為止；寫一筆 `password.expired`（已在須改密碼狀態時不重複） | 沿用既有的受限 session，不另設流程 |
| ★ 登入時檢查現有密碼 | 本機密碼驗證成功後，local provider 用當下的明文依有效政策（含下限）檢查長度、字元組成、帳號名稱、弱密碼清單（不檢查歷史）；明文只在 provider 內使用，只把違規代碼往後傳（有 TOTP 時暫存在 `login_challenge.password_violations`，第二步成功才套用）。不符合時與到期相同：設 `must_change_password`、受限 session；寫 `password.noncompliant`（`details` 只有違規代碼），同一帳號在改密碼前只記一次（以 `password_changed_at` 之後是否已有紀錄判斷）。密碼錯誤或第二步失敗時不套用 | 調嚴政策後，舊的弱密碼不必等到期就會被要求更換 |
| 提醒 | `/api/me` 回傳 `password_expires_at`、`password_expiry_reminder`（進入提醒期間）；畫面在每頁頂端顯示提醒並連到「我的帳號」。通知管道（Email 等）留到通知里程碑 | 目前沒有通知功能 |
| 鎖定 | 連錯次數與鎖定時間改由有效政策決定；移除 `CRX_LOGIN_MAX_FAILURES` / `CRX_LOGIN_LOCKOUT_MINUTES`（設定 `extra="ignore"`，舊 .env 留著也不會出錯）。`account.locked` 的 `details` 記錄當時的次數與分鐘數 | design.md「鎖定規則由政策決定」 |
| 下次登入須更換 | 修改政策時可勾選，受此政策管轄的本機帳號一律設 `must_change_password`；指派政策給單一帳號時也可勾選。因為每次請求都會檢查這個旗標，已登入的工作階段也會立即受限 | design.md「可勾選下次登入須更換」 |

### 重設密碼與自動產生

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| API | `POST /api/users/{id}/password` 的 body 為 `{new_password}` 或 `{generate: true}` 擇一，另有 `require_password_change`（預設 true，畫面預設勾選）；回應改為 200 `{generated_password}`（手動輸入時為 null），`Cache-Control: no-store` | 產生的密碼要回給管理員 |
| 產生規則 | `secrets` 產生，長度 max(最短長度, 20)，排除易混淆字元，保證各類字元最少碼數，再用同一套規則檢查 | 符合該帳號的政策 |
| 不留痕跡 | 產生的密碼只出現在這次回應：不存明文、不寫稽核（`details` 只有 `generated`、`require_change`、`policy_id`）、程式不記錄 request / response body；測試以 caplog（DEBUG）與刻意製造的錯誤路徑確認 log、例外追蹤與稽核都不含密碼。日後若加入會擷取區域變數的錯誤追蹤（如 Sentry），必須關閉區域變數擷取 | design.md「只顯示一次、不寫進稽核」 |
| 工作階段 | 不論手動或產生、是否勾選須更換，一律撤銷該帳號所有 session | 沿用 M1a |
| 畫面 | 產生後只顯示一次並可複製，關閉對話框即從記憶體清除 | 避免留在畫面上 |

### 強制兩階段認證（`require_totp`）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 規則項目 | `require_totp`（「強制啟用兩階段認證」），預設關閉；納入下限與執行時取嚴（系統預設開啟時，客戶規則關閉也照樣要求） | 使用者需求 |
| 適用範圍 | 本機帳號以密碼登入時（provider 為 local 且有本機密碼）；SSO 帳號不適用 | SSO 由 IdP 負責 MFA |
| 受限 session | 尚未啟用 TOTP 時，密碼驗證成功後只給「待設定 TOTP」的受限 session（與 `require_admin_totp` 相同機制）：只能存取 `AnyPrincipal` 端點（`/api/me`、設定 / 確認 TOTP、讀取適用規則、偏好、登出），其他 API 回 403 `totp_enrollment_required`；完成設定即解除 | 沿用既有的受限 session |
| ★ 先改密碼 | 同時須改密碼時先改密碼：`restriction_of` 改為「須改密碼」優先於「待設定 TOTP」（`require_admin_totp` 也一樣）。改完密碼會登出，下次登入再要求設定 TOTP；此時登入回應的 `status` 為 `ok` 而非 `totp_enrollment_required`。前端登入頁一律以 `/api/me` 的 `restriction` 決定導向，不依賴 `status` | 使用者確認；改密碼本來就會結束工作階段 |
| 不可自行停用 | 規則要求時 `POST /api/me/totp/disable` 回 409 `totp_required_by_password_policy`（`require_admin_totp` 仍為 `totp_required_by_policy`）；`/api/me` 新增 `totp_required`，「我的帳號」據此隱藏停用並說明原因 | 使用者需求 |
| 管理員重設 TOTP | 既有行為：清除 TOTP 並撤銷所有 session；規則要求時下次登入即進入受限 session 重新設定 | 使用者需求 |
| 稽核 | 新動作 `totp.enrollment_required`，`details` 為 `{provider, required_by}`（`require_admin_totp` / `password_policy`）。每個受限的登入只記一次；須先改密碼時不記，等到「待設定 TOTP」真正成為待辦步驟的那次登入才記 | 使用者需求「每次受限只記一次」 |

### 複製與預設規則

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 複製規則 | `POST /api/password-policies/{id}/copy`（body 可帶 `tenant_id`）：建立非預設的複本，名稱「原名稱 (複本)」，已被使用時依序改為「(複本 2)」「(複本 3)」…；複製規則項目與說明。目標層級：呼叫者能管理來源的層級時就是來源的層級，否則（客戶管理員複製系統規則）為呼叫者自己的客戶；複本建在客戶底下時一樣要通過下限檢查。稽核為 `password_policy.create`，`details` 含 `copied_from`。畫面複製後直接開啟編輯抽屜 | 使用者需求；客戶管理員能以系統規則為起點 |
| 清單樣式 | 規則名稱與使用者清單的帳號用同一種連結樣式（`crx-link`：accent 色、粗體）；名稱開啟的是編輯抽屜而非換頁，所以用 `TableLink.ts` 新增的 `tableAction()`（外觀相同的 `<button>`，可用鍵盤操作）。說明另成「說明」欄，放在名稱之後：`ink-muted`、單行截斷、完整內容放 tooltip，沒有說明時顯示「—」 | 手動驗證回饋；連結與次要文字全站一致 |
| 預設規則 | 清單新增「預設」欄：非預設的規則有「設為預設」，客戶預設有「取消預設」（改用系統預設），系統預設只能被取代。客戶管理員只能設定自己客戶的預設（系統規則 403、別的客戶 404）。帳號「指定規則」的下拉保留「沿用預設」，並顯示目前會沿用哪一組：「沿用預設（目前：<名稱>）」 | 使用者需求 |

### 表格樣式（全站規則，2026-11-27）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 表格內的操作按鈕 | 一律用 `TableActionButton`（render function 用 `components/tableButton.ts` 的 `tableButton()`）：小尺寸（tiny）外框按鈕；一般操作（複製、編輯、解鎖、設為預設、取消預設…）用 accent 色外框與文字，危險操作（刪除、移除）用 status-critical 外框與文字。不再混用 secondary、quaternary、warning 等樣式。顏色取自 tokens 的實際色碼（Naive UI 需要實際色碼才能算出 hover 色），隨深淺主題切換。已套用：密碼規則、使用者、使用者詳細頁的角色指派、客戶詳細頁的 Site 列表。（2026-11-29 起擴充為全站規則，表格外的按鈕也一樣，見「介面修正」的「全站按鈕樣式」） | 使用者確認；同一種操作在每個表格看起來都一樣，危險操作一眼可辨 |
| ★ 每列一行 | 表格每列只顯示一行：文字欄位設 `ellipsis: { tooltip: true }`（超出時截斷，tooltip 顯示全文），徽章、按鈕、數字欄位加 `crx-nowrap`；各欄給預設寬度，讓常見內容（如「predefined-pwd-rule」「5 次錯誤鎖 15 分鐘」）連同表頭都不被截斷，`scroll-x` 為各欄寬度總和，視窗較窄時橫向捲動而不擠壓欄位。已套用：密碼規則、使用者列表 | 使用者確認；列高固定，掃讀容易 |
| 空值 | 沒有內容的欄位顯示 ink-muted 的「—」（例如沒有說明、「與系統預設比較」沒有比較寬鬆時）；比系統預設寬鬆時維持「比系統預設寬鬆」警示徽章 | 使用者確認；空白容易被誤會成還在載入 |
| 測試 | 頁面掛載測試檢查：表格內操作按鈕都是 `crx-table-action`（tiny、ghost），只有刪除帶 `--danger`；每個儲存格不是截斷（`n-ellipsis`）就是 `crx-nowrap`；「與系統預設比較」的「—」與警示 | 新增的表格照規則做 |

### 複製使用者與解鎖

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 複製使用者 | 使用者清單與詳細頁的「複製」開啟新增使用者對話框，預先帶入客戶（不可改）、角色指派、密碼規則、「允許自行修改信任 IP」，信任 IP 以勾選決定是否複製；帳號、顯示名稱、Email、密碼重新輸入（密碼可自動產生，只顯示一次）。TOTP 金鑰、登入紀錄、鎖定狀態一律不複製 | 使用者需求 |
| API | `POST /api/users` 新增 `roles`（建立時一併指派，規則與 `POST /api/users/{id}/roles` 相同）、`generate_password`（與 `password` 擇一；回應帶 `generated_password`、`Cache-Control: no-store`）、`copied_from`、`copy_trusted_ips`。伺服器只依 `copied_from` 複製信任 IP，其餘欄位都由請求帶入並照常驗證 | 角色與規則由畫面帶入、可調整；伺服器不會「自動」多給權限 |
| 跨租戶 | `copied_from` 必須是呼叫者看得到的帳號（否則 404），且與新帳號同一客戶（否則 422 `copy_tenant_mismatch`，系統管理員也一樣）；角色的 Site 必須屬於新帳號的客戶（422 `site_not_in_user_tenant`）；複製信任 IP 需要 `trusted_ip.manage` | 不能複製別的客戶的帳號，也不能把角色帶到別的客戶 |
| 稽核 | `user.create` 的 `details` 記錄 `copied_from`、`copy_trusted_ips`、複製的網段、`roles`、`generated`、`policy_id`（不含密碼；名稱含 `password` 的鍵會被遮蔽，所以不用 `password_policy_id`） | 使用者需求 |
| ★ 解鎖 | `POST /api/users/{id}/unlock` 清除 `failed_login_count` 與 `locked_until`，稽核 `user.unlock`（`details` 記錄解鎖前的值）；權限同使用者管理（`user.manage`，範圍外 404）。清單與詳細頁對鎖定中的帳號顯示「解鎖」 | 使用者需求；不必等鎖定時間結束 |

### 登入頁主題

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ localStorage | 只記錄「上次在此瀏覽器登入的帳號」的偏好：登入（或 `/api/me` 重新載入）時以帳號偏好為準並寫入 localStorage，帳號在登入狀態下修改時也同步寫入；登出後保留。登入頁與首次繪製使用它，沒有時跟隨系統 | 使用者確認 |
| 登入頁切換 | 未登入時的主題切換只是當頁的臨時預覽：不寫 localStorage、不寫帳號；登出或重新整理即回到 localStorage 的值；登入後一律套用帳號偏好，不會把預覽存回帳號 | 使用者確認 |

### 登入後導向與部署後的快取（2026-11-27）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 原因 | 手動驗證時，規則要求 TOTP 的帳號登入後停在登入頁並顯示「操作失敗（unknown）」，重新整理才進入設定頁。「unknown」表示錯誤不是 API 錯誤：nginx 的 `index.html` 沒有 `Cache-Control`（瀏覽器可依 `Last-Modified` 自行沿用快取），重建後瀏覽器仍用舊的 `index.html`，延遲載入的頁面 chunk 已不存在；而 `try_files` 對不存在的 `/assets/*.js` 也回 `index.html`（200、HTML），動態 import 因此失敗並拋出 TypeError。重新整理時重新驗證 `index.html` 才恢復。API 本身（登入回應、受限 session 的 `/api/me`）沒有問題 | 以 curl 確認：不存在的 asset 回 200、`index.html` 只有 `Last-Modified` / `ETag` |
| nginx | `/assets/` 只送實際存在的檔案（不存在回 404）並長期快取；其他路徑（`index.html` 與前端路由）`expires -1`（每次重新驗證）。用 `expires` 而非 `add_header`，以免該 location 不再繼承 server 層級的安全標頭 | 部署後立即用到新版，舊 chunk 不會被當成 HTML 載入 |
| 前端 | router 的 `onError` 與登入頁遇到 chunk 載入失敗時，改以整頁載入目標頁（取得目前版本），不顯示錯誤。登入成功後依 `/api/me` 的 `restriction` 直接導向待辦步驟（須改密碼 → 我的帳號；待設定 TOTP → 設定頁；兩者並存時先改密碼，與後端相同），TOTP 第二步完成後也一樣 | 登入已成功，不應停在登入頁 |
| 錯誤訊息 | `useApiError` 對沒有對應文字的 API 錯誤顯示「操作失敗（HTTP 狀態 代碼）」，例如「操作失敗（403 some_code）」；不是 API 錯誤時顯示錯誤名稱與訊息（截到 200 字），不再只有「unknown」 | 回報時看得出實際原因 |
| 測試 | `src/views/LoginView.spec.ts` 以真正的 App、路由與 navigation guard（`createAppRouter(createMemoryHistory())`）跑登入流程：`totp_enrollment_required`、須改密碼、TOTP 第二步後須改密碼 / 無待辦、chunk 載入失敗改整頁載入、未知錯誤碼的訊息；`useApiError.spec.ts` 測訊息格式 | 頁面掛載測試只看單頁，抓不到登入後的導向 |
| 登入頁說明文字 | 標語下方的中文由「自動換證・推送確認・失敗回滾」改為「憑證派送與檢測平台」（沿用 `app.tagline`，移除 `app.description`）。`docs/ui/README.md` 的「中文情境可補一句說明」是選用項目，未修改設計規範 | 使用者確認 |

### 表格欄位設定（共用元件）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 偏好存放 | `app_user.preferences.tables.<清單>` = `{columns: [{key, visible, export}], widths: {key: px}}`；最多 20 個清單、每清單 64 欄、寬度 40–2000。PATCH 依清單合併，值為 null 表示還原預設；讀取時逐清單驗證，不合格的那個清單丟棄。不寫稽核（沿用 M1e 偏好的例外） | 之後其他清單可直接沿用 |
| 對應欄位定義 | 前端以欄位定義為準：已存的設定中未知的欄位丟棄、新增的欄位接在最後並用預設值（M5 WP-4l 起改放在欄位定義中前一欄的後面）；至少要有一個表格欄與一個匯出欄 | 升級後已存的設定不會壞 |
| 稽核 Log 欄位 | 可選欄位就是 CSV 的 18 欄，預設順序與 CSV 相同；表格預設顯示的欄位與 M1b 相同，原本合併的「客戶 / Site」、「對象」拆成各自的欄；CSV 預設 18 欄全選（含雜湊）。順序共用，「表格」與「CSV」分開勾選（使用者確認）。查詢 API 的每筆紀錄新增 `prev_hash`、`hash` | 使用者確認 |
| ★ CSV 欄位可選 | `GET /api/audit-logs/export.csv` 新增 `columns`（逗號分隔、依輸出順序，須為 18 欄的子集、不可重複；省略為全部）；不合法回 422 `invalid_columns` 並寫失敗紀錄；`audit.export` 的 `details` 記錄 `columns`。少了驗證雜湊所需的欄位（雜湊範圍內的欄位與 `prev_hash`、`hash`）時，欄位面板提示「無法離線驗證」 | 歸檔用途仍可用預設匯出 |
| 互動 | 面板：拖拉把手排序，另有上移 / 下移按鈕供鍵盤操作，「還原預設」清除顯示、順序與寬度。表頭可直接拖拉到另一欄排序；表頭右緣拖拉調整寬度（最小 60px），雙擊還原該欄預設寬度，聚焦時可用左右方向鍵調整。變更立即套用，停止操作 500ms 後一次存回帳號 | 需求 |
| 寬度實作 | 自製表頭把手（pointer events），不使用 Naive UI 的 `resizable` | Naive UI 把拖拉後的寬度存在內部狀態，外部無法還原成預設寬度 |

### 前端頁面掛載測試

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 頁面 smoke test | `src/views/pages.spec.ts` 對 app router 的每一個路由頁面，用 `createApp` 掛到 happy-dom（經 `RouterView`，含 Naive UI providers；在 `fetch` 層 mock API），確認 Vue 的 `errorHandler` 沒收到錯誤（涵蓋 setup、render、async `onMounted`）、頁面有內容、沒有呼叫未 mock 的 API；另掛載 App shell 檢查密碼到期提醒。路由自動列舉，新增頁面不必改測試；新頁面用到新的 API 時，須在測試的 mock 表補上 | 密碼政策頁曾因 `<script setup>` 在宣告前使用變數（TDZ）而整頁空白，單元測試抓不到；沿用 M1b 不引入 `@vue/test-utils` 的決定 |

## 介面通用改善（2026-11-27）

> 歸屬 Milestone M1f（PR #13，治理決策 D1）。

範圍：路徑導覽、全站表格的欄位設定、側欄選取標示、Logo 改用 SVG。只改前端與文件。

### 路徑導覽（breadcrumb）

> 「樣式：箭頭色塊」對應待確認事項 Q-23，仍待確認；目前畫面維持不變，但不視為規格決定（治理決策 D6）。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 層級定義 | 每個路由的 `meta.title`（i18n key）是該頁的名稱；側欄選單以外的頁面都要有 `meta.parent`（上一層的路由名稱）。側欄選單項目集中在 `src/router/menu.ts`，選單文字也取自 `meta.title`；巢狀頁的側欄選取改由層級往上找第一個選單項目，不再另列 `children` | 層級只定義一次；新增巢狀頁只要寫 meta |
| 套用範圍 | 客戶詳細（客戶與 Site › 客戶名稱）、使用者詳細（使用者 › 顯示名稱 (帳號)）、設定 TOTP（我的帳號 › 設定兩階段認證）。機制支援多層與每層的動態名稱；Site 詳細／編輯頁之後的里程碑再加 | 使用者確認，先套用既有巢狀頁 |
| 動態名稱 | 頁面載入後以 `useBreadcrumbLabel(() => 名稱)` 提供；載入前顯示 `meta.title` 的預設文字（如「客戶資料」）。路徑改變時清空，避免顯示上一頁的名稱 | 名稱來自 API，路由本身不知道 |
| 呈現 | 頁面標題（卡片）上方；只有巢狀頁顯示，受限 session（待改密碼／待設 TOTP）不顯示。語意為 `<nav aria-label>` + `<ol>`，最後一節 `aria-current="page"`、不可點。每節最寬 240px，超出時截斷並以 tooltip 顯示全文；寬度 ≤ 640px 只顯示最後兩節（上一層與目前） | 使用者需求 |
| ★ 樣式：箭頭色塊 | （2026-11-30 起字級、尺寸、目前層底色與外框由「介面修正」的「路徑導覽的字級、底色與外框」取代）手動驗證後改為類似終端機 Powerline 的箭頭色塊，取代原本的文字連結加「›」：每一層一個色塊，高 24px、字級 `caption`，左內距 `space-3`、右內距 `space-2`（各加箭頭寬 8px）；右側以 `clip-path` 切成箭頭，下一塊左側切出對應的凹口，以負邊距疊在前一塊的箭頭下（留 2px 底色當分隔），前面的色塊疊在上層，箭頭尖端點到的是自己那一層。第一塊（手機寬度時為倒數第二塊）左側平直、`radius-sm` 圓角。不再顯示文字分隔符號。上層：`bg-300` 底、`ink-muted` 字，可點；hover 與鍵盤 focus 時文字改 `accent`，focus 另有 `focus-ring` 外框。目前這一層：`accent` 底，深色主題用 `bg-000` 字（14.82:1）、淺色主題用 `on-primary` 白字（5.70:1）。只用中性色與 accent，不用狀態色。色塊底色畫在被裁切的 `::before`，色塊本身不裁切，focus 外框才不會被切掉 | 使用者回饋（手動驗證）；其餘對比：上層 `ink-muted` / `bg-300` 深 9.00、淺 5.51，hover `accent` / `bg-300` 深 11.70、淺 4.51 |
| ★ 回上一層保留狀態 | 清單的篩選與分頁放在 URL query（`useListQuery`：預設值不寫入 URL、其他 key 保留，`router.replace` 更新；router-view 以 path 為 key，改 query 不會重新掛載）。使用者清單：`q`、`tenant`、`status`、`page`；客戶清單：`page`。麵包屑的上一層連結用該層最後一次的完整網址（同一筆項目時），所以會帶回原本的 query；內容區的捲動位置依完整網址記住，回到該網址時待資料載入撐開高度後還原（最多重試約 1.5 秒，使用者一捲動就停止），新開的頁面捲到頂端。只存在記憶體，重新整理以 URL 為準。目前表格沒有排序功能，`useListQuery` 預留 `sort` | 使用者需求；URL 也能分享、瀏覽器上一頁一樣適用 |
| 測試 | `pages.spec.ts` 檢查：每個頁面都有可翻譯的 `meta.title`；選單以外（登入、無權限頁除外）的頁面都有 `meta.parent`，層級無循環且最上層是選單項目；從帶 query 的使用者清單進詳細頁，麵包屑連結帶回原 query、最後一節不是連結、側欄仍選取「使用者」；客戶詳細頁顯示客戶名稱；沒有「›」、每層一個色塊、目前這一層為 accent 色塊。`AppBreadcrumb.spec.ts` 從元件原始碼讀出每個主題實際使用的文字／底色 token，計算上層、hover、目前這一層三組對比，深淺主題都必須 ≥ 4.5:1，並檢查沒有使用狀態色 | — |

### 全站表格的欄位設定

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 套用範圍 | M1d 的共用元件（表頭拖拉排序、拖拉欄寬、雙擊還原、勾選顯示、還原預設）套用到所有表格，各有 `tableKey`：`audit_log`（稽核 Log）、`users`（使用者）、`password_policies`（密碼規則）、`tenants`（客戶）、`tenant_sites`（客戶詳細頁的 Site）、`user_roles`（使用者詳細頁的角色指派）。預設欄位、順序與寬度維持原樣；原本沒有寬度的客戶、Site、角色表格補上預設寬度，並套用「每列一行」規則。只有稽核 Log 有 CSV 勾選。信任 IP 是輸入框清單、不是表格，維持現狀 | 使用者需求；使用者確認信任 IP 不改 |
| ★ 固定欄 | 欄位定義加 `pin: 'start' \| 'end'`。第一欄（名稱、帳號、角色）`start`、「操作」欄 `end`：一律顯示（勾選框停用）、位置不可變（面板顯示鎖頭、上下移停用；表頭不可拖動也不是放置目標），可調寬；已存的設定讀取與每次變更都經 `normalize()` 歸位，所以舊設定或拖拉都不會把它們移開。輸出 Naive UI 的 `fixed: 'left' / 'right'`，橫向捲動時黏在兩側；底色沿用實心的表頭／儲存格色，邊緣加 hairline 與陰影（深色主題陰影較深）。稽核 Log 沒有名稱與操作欄，不固定 | 使用者確認 |
| 入口 | 每個表格正上方靠右一列（`crx-table-tools`）放「欄位」按鈕；稽核 Log 的欄位按鈕也移到這裡，「匯出 CSV」留在卡片標頭 | 使用者需求：入口統一在表格右上角；分頁籤內的表格沒有卡片標頭 |
| 實作 | 表頭的 `position: relative`（調寬把手的定位）不套用在固定欄，避免破壞 sticky；每個 `<n-data-table>` 帶 `data-table-key` | — |
| 測試 | `pages.spec.ts`：每個掛載頁面的表格都有 `data-table-key`；靜態掃描所有 `.vue`，每個 `<n-data-table>` 都綁 `tableKey` 與 `tableColumns`、各 `tableKey` 不重複、只有稽核 Log 有 `defaultExport`；五個表格的第一欄為 fixed-left、操作欄為 fixed-right。`layout.spec.ts`／`useTableColumns.spec.ts`：固定欄在打亂的已存設定中歸位、不可隱藏、移動不越過固定欄、輸出 `fixed` | — |

### 側欄選取標示

> 對應待確認事項 Q-20，仍待確認；目前畫面維持不變，但不視為規格決定（治理決策 D6）。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 選取項目 | 取代 M1e「版面」的「左側 2px `accent`」：改為左右對稱的「[ ]」。兩側都是同一個圓角 `::before` 方框的 inset 陰影（`inset 2px 0 0` 與 `inset -2px 0 0`），所以右側與左側線寬、圓角、上下長度完全鏡像；方框左右各內縮 8px 並明確寫在 CSS，展開（220px）與收合（64px）時都對稱。~~`docs/ui/README.md`「版面」的說明未修改（設計規範副本）~~（2026-11-30 起底色改為 `nav-selected-bg` 並更新該段說明，見「介面修正」的「側欄目前路徑與分支線」） | 使用者需求 |

### Logo 改用 SVG

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 品牌圖檔 | 取代 M1e「品牌圖檔」：圖形標誌改用 `docs/ui/assets/certrobox-mark-dark.svg`（深色主題）與 `certrobox-mark-light.svg`（淺色主題），副本放在 `frontend/src/assets/brand/`；`BrandMark` 依 `resolvedTheme` 切換，以 `<img>` 載入（不用 `v-html`，SVG 標記不進入頁面 DOM）。favicon 改為 `certrobox-favicon.svg`（`frontend/public/favicon.svg`）。移除前端的 PNG 縮圖；`docs/ui/assets` 的 PNG 留作參考 | 向量檔任何尺寸都清楚、檔案小（約 5 KB）；深淺主題各有對比合適的漸層 |
| 文件 | 依使用者要求更新 `docs/ui/README.md`「品牌識別」素材表與 `docs/ui/assets/README.md`（其餘設計規範內容未改） | 使用者需求 |
| 測試 | `pages.spec.ts`：深色／淺色主題載入對應的 SVG，切換主題時跟著換，且是 `<img>`；`src/assets/brand/brand.spec.ts`：前端副本與 `docs/ui/assets` 完全一致，且不含 script、事件屬性或外部參照 | Docker build 讀不到 `docs/`，副本不可漂移 |

## M1c 外部身分登入（2026-11-28）

範圍：design.md「外部身分登入（SAML / OIDC）」。包括：

- SAML 2.0 與 OIDC（含 Google）登入；
- 客戶層級與系統層級的外部帳號來源、email 網域綁定；
- 帳號綁定與選配的自動建立、角色對應；
- MFA 與信任 IP 規則、系統管理員保留本機登入、稽核；
- 識別優先的登入頁與外部帳號來源的設定畫面。

> 標 ★ 的項目屬於設計面的變更或補充，應依本文件「治理決策（2026-12-02）」D4 的分類決定後續處理：
>
> - 系統設計類：經正式核准後同步至原始設計 v5。
> - Design System 類：同步至正式 Design System。
> - 純實作類：保留於實作決策或對應技術文件。
> - 尚待確認的項目：維持待確認，不自行同步或推定。
>
> Repository 的 `docs/design.md` 是原始設計的匯出副本，不直接手動修改。

### 本機帳號與外部帳號

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 帳號類型 | `app_user.account_type`：`local`（密碼 + TOTP）或 `external`（只經外部帳號來源登入）。CHECK 要求外部帳號沒有本機密碼、本機帳號一定有。migration 0004 依 `password_hash` 回填。程式一律以 `is_local()`（依帳號類型）區分，不再以「有沒有密碼」判斷 | 使用者要求程式以「本機帳號 / 外部帳號」區分，日後 LDAP / RADIUS 帳號也屬於外部帳號 |
| ★ 不混用 | 本機帳號只能用密碼登入，不綁定外部身分；外部帳號只能經外部帳號來源登入。以密碼登入外部帳號一律失敗，原因記為 `external_account_password_login`，且**不累加**錯誤次數 | 規則單純；外部帳號不會被人以亂試密碼的方式鎖住 |
| ★ 系統管理員 | `system_admin` 只能指派給本機帳號：API 回 422 `system_admin_requires_local`，DB 也有 trigger（指派角色時，以及把帳號改成外部帳號時） | design.md「系統管理員永遠保留本機登入（密碼 + TOTP），不可關閉」 |
| ★ MFA | 外部帳號不套用密碼規則的 `require_totp`，也不套用系統設定 `require_admin_totp`，MFA 由 IdP 負責。只有來源的「另要求本機兩階段認證」會要求 TOTP：已綁定的帳號進 TOTP 步驟，未綁定的帳號給既有的「待設定 TOTP」受限 session。停用 TOTP 時回 409 `totp_required_by_idp` | 使用者需求「SSO 帳號不套用密碼規則與強制兩階段認證」 |
| 受限狀態 | 外部帳號不因 `must_change_password` 受限（沒有密碼可改）；`/api/me` 的 `totp_required` 依帳號類型與 session 的來源計算；`/api/me` 新增 `account_type` | 探查時發現的缺口 |
| 信任 IP、停用、鎖定 | 沿用 `login_flow` 的共用後段：外部登入同樣先檢查帳號狀態與信任 IP（不符時稽核 `source_ip_not_trusted`） | design.md「信任 IP：SSO 登入回來後一樣檢查」 |
| 建立外部帳號 | `POST /api/users` 新增 `account_type`。外部帳號不帶密碼、必須有 Email（首次登入時以 Email 綁定），也不設 `must_change_password`。重設密碼與改密碼回 409 `no_local_password` | 「預設由管理員先建帳號，首次 SSO 登入時綁定」 |

### 資料模型（migration 0004）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 單一資料表 | 所有外部帳號來源都放在 `tenant_idp`：`type`（saml / oidc，VARCHAR + CHECK）、類型專屬設定放在 `config` JSONB（以 `app/sso/config.py` 依類型的 Pydantic 模型驗證）、所有機密放在 `secrets_enc`（一個 vault blob，purpose `tenant_idp.secrets:<id>`），`secrets_set` 只記哪些機密已設定 | 使用者要求預留 LDAP / RADIUS：新增類型只要加 enum 值與一組設定 / 機密模型 |
| 系統層級 | `tenant_id` 為 NULL 表示系統層級，給平台帳號用。CHECK 規定系統層級不可自動建立帳號，也不能有角色對應（API 422 `idp_system_no_auto_create`） | design.md 只寫「可依客戶開啟自動建立」；平台帳號範圍是全部客戶，不宜自動產生 |
| 網域 | `tenant_idp_domain`（domain citext PK）：一個網域在全系統只能屬於一個來源。網域以 IDNA 正規化、不分大小寫 | 避免 A 客戶的身分登入到 B 客戶，也讓識別優先的登入能依網域導向唯一的來源 |
| 身分綁定 | `user_identity.provider_id` 改為必填並參照 `tenant_idp`（CASCADE），唯一鍵改為 `(provider_id, subject)` 與 `(user_id, provider_id)`。trigger 要求來源的客戶與類型都和帳號一致，且帳號是外部帳號 | 即使程式有漏洞，A 客戶的來源也無法綁定 B 客戶或平台的帳號 |
| 不可變 | `tenant_idp` 的 `tenant_id` 與 `type` 不可變更（trigger） | 與密碼規則相同的作法 |
| 流程狀態 | `sso_login_state`（state 雜湊、瀏覽器綁定雜湊、SAML request ID、OIDC nonce、vault 加密的 PKCE verifier、來源 IP、10 分鐘）、`sso_ticket`（一次性、60 秒）、`saml_assertion_seen`（防重放，保留到 assertion 到期 + 時鐘誤差）、`idp_metadata_cache`（discovery / JWKS）、`rate_limit_counter`（固定時間窗計數）；session 與 TOTP challenge 加 `login_idp_id` | 全部存在資料庫，多個 api 實例共用，不依賴 Valkey |

### 登入流程

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| Provider | `app/auth/providers/external.py` 的 `ExternalSourceProvider` 把通過驗證的身分（`ExternalIdentity`）對應到帳號，各類型共用。`PrimaryAuthOutcome` 新增 `idp_id`、`idp_requires_totp`、`count_failure`、`unknown_user_reason`、`audit_tenant_id`、`audit_details` | M1a 預留的 provider 介面；之後的步驟都沿用 `login_flow` |
| 帳號對應 | 依序比對：① `(來源, subject)` 已綁定；② 首次以 Email 綁定同客戶（系統層級則為平台帳號）的外部帳號；③ 來源開啟自動建立時建立外部帳號（帳號名稱為 Email）。~~每次登入都檢查斷言的 Email 網域屬於該來源。~~（2026-11-29 起只有 ③ 自動建立時檢查網域，見「介面修正」的「多 IdP 導向規則」）下列情況不綁定、登入失敗：Email 屬於本機帳號（`sso_email_is_local_account`）、該帳號已綁定此來源的另一個 subject（`sso_account_bound_to_other_subject`）、帳號名稱已被使用（`sso_auto_create_username_taken`） | design.md「以唯一識別綁定，email 只用於首次比對」 |
| ★ 一次性票交接 | 回呼端點（SAML ACS 為跨站 POST，OIDC 為跨站 GET）只驗證回應，然後把身分存成一次性票，303 導向 `/login/sso#ticket=…`。票放在 fragment，不會進入 log 與 Referer。前端以同站請求 `POST /api/auth/sso/complete` 送出票，由後端完成登入 | session cookie 維持 `SameSite=Strict`，不必改成 Lax；需要 TOTP 時直接沿用既有的第二步畫面 |
| 防登入 CSRF | `/start` 設 `crx_sso` cookie（HttpOnly、Secure、Strict、Path=/api/auth/sso），state 記錄它的雜湊。complete 時必須是同一個瀏覽器（cookie 相符）且來源 IP 相同，否則 `sso_browser_mismatch` / `sso_ticket_ip_mismatch`。state 與票都只能用一次 | 別人瀏覽器取得的票拿來也沒用 |
| 回呼錯誤 | 導向 `/login?sso_error=<代碼>`。驗證類失敗一律只顯示「登入失敗」，原因只寫在稽核；只有 `sso_idp_timeout`、`sso_idp_unreachable`、`sso_idp_error` 會顯示明確訊息 | 使用者需求「逾時與失敗時登入頁顯示明確錯誤」，同時不透露驗證細節 |
| 停用 / 刪除來源 | 停用或刪除來源時，撤銷經它登入的所有 session（`idp_disabled` / `idp_deleted`）；解除綁定時撤銷該帳號所有 session | 與停用帳號的處理一致 |

### SAML

> 下表「xmlsec 系統套件」與原始設計 v5「需要 xmlsec 系統套件，裝在 api 映像內」不同；是否為正式核准的規格變更待確認，不回寫 v5（治理決策 D4，Q-38）。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 套件 | python3-saml（strict 模式，以 xmlsec 驗章）。要求 Assertion 一定要有簽章，驗 Audience、Destination、Issuer、時間範圍與 SubjectConfirmation，拒絕已淘汰的演算法；錯誤碼對應到稽核原因（`saml_invalid_signature`、`saml_audience_mismatch`、`saml_destination_mismatch`、`saml_expired`…） | design.md 實作注意 |
| ★ xmlsec 系統套件 | PyPI 的 xmlsec 1.3.18 manylinux wheel 已靜態連結 libxmlsec1 / libxml2，而且與 lxml 6.1.3 用同一版 libxml2（2.14.6），所以 api 映像不另外安裝 apt 套件。Dockerfile 建置時檢查兩者的 libxml2 版本相同，不同就讓建置失敗 | 另裝系統套件反而可能造成 libxml2 版本不一致（python3-saml 會把 lxml 的樹交給 xmlsec）。design.md「需要 xmlsec 系統套件，裝在 api 映像內」改以 wheel 內建的 xmlsec 達成 |
| InResponseTo | 只接受 SP 發起的登入：回應的 InResponseTo 必須等於這次 AuthnRequest 的 ID。python3-saml 對沒有 InResponseTo 的回應會放行，所以另外檢查；IdP 發起的登入（未請求的回應）一律拒絕 | 防重放與注入；IdP-initiated 列為延後項目 |
| 重放 | Assertion ID 寫入 `saml_assertion_seen`（主鍵為 來源 + ID），保留到 NotOnOrAfter + 300 秒；重複時記為 `saml_replay`。state 也只能用一次（`sso_state_reused`） | design.md「防止重放」 |
| 時鐘誤差 | 採用 python3-saml 預設的 `ALLOWED_CLOCK_DRIFT`（300 秒） | 與常見 IdP 的設定相容 |
| SP 金鑰 | 建立 SAML 來源時產生 RSA 3072 金鑰與 5 年期的自簽憑證：私鑰存 vault，憑證放在 config 並出現在 SP metadata。AuthnRequest 以 HTTP-Redirect 送出並簽章（RSA-SHA256）。提供「重新產生 SP 金鑰」（`idp.sp_key_rotate`） | 使用者要求簽章金鑰存進 vault |
| IdP 設定 | 貼上或上傳 IdP metadata，取出 Entity ID、HTTP-Redirect 的 SSO URL 與簽章憑證（最多 4 張，供金鑰輪替）。也可在 config 直接給這三項。平台不從網址下載 metadata。Email 預設取 email 格式的 NameID 或常見屬性，可指定屬性名稱 | 離線 appliance、避免 SSRF |
| 到期 | `tenant_idp.cert_not_after` 記錄 SP 與 IdP 憑證中最早的到期日，清單與詳細頁會顯示；通知管道等通知模組 | design.md「SP 簽章憑證與 IdP 憑證的到期日納入到期通知」 |
| SP metadata | `GET /api/auth/sso/saml/{id}/metadata` 公開，Entity ID 就是這個網址 | 一般 SP metadata 本來就公開；IdP 可直接匯入 |

### OIDC

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 流程 | Authorization Code + PKCE（S256），帶 state 與 nonce。Redirect URI 每個來源各自一個：`…/api/auth/sso/oidc/<id>/callback`。若回呼帶有 RFC 9207 的 `iss` 參數，必須等於設定的 issuer | 防 mix-up 攻擊 |
| ID Token | 以 PyJWT 驗證：<br>① 簽章只接受 RS256 / PS256 / ES256，且需在 discovery 宣告的演算法內；拒絕 none 與 HS*。<br>② `iss` 必須完全相同，`aud` 必須包含 client ID；有多個 aud 或帶 `azp` 時，`azp` 必須等於 client ID。<br>③ `exp` / `iat` 容許 60 秒誤差。<br>④ `nonce` 需相符。<br>⑤ `email_verified` 必須為 true。<br>⑥ 有設定時檢查 Google Workspace 的 `hd`。<br>token 端點的 4xx 回應記為 `oidc_token_rejected`（登入失敗），不視為 IdP 故障 | design.md「驗證 state、nonce、iss、aud、exp 與簽章」 |
| Google | 以通用 OIDC 設定，issuer 為 `https://accounts.google.com`，不寫死廠商。開發環境的 Redirect URI 為 `https://localhost:8443/api/auth/sso/oidc/<id>/callback` | 使用者需求 |
| Client secret | 唯寫：API 只回 `secrets_set`，畫面顯示「已設定 / 未設定」。修改時稽核只記 `secrets_changed: ["client_secret"]`；傳 `""` 表示移除 | 使用者需求 |

### Worker 代連

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 代連 | OIDC 的 discovery、token、JWKS 由 worker 連線，api 不直接連外（使用者確認） | 維持 design.md 的網路表：只有 worker 在 crx_egress |
| ★ 專用佇列 | worker 容器內同一個程序跑兩個 arq Worker：一般佇列（`CRX_WORKER_MAX_JOBS`）與 `crx:auth`（`CRX_AUTH_WORKER_MAX_JOBS`，預設 10）。登入用的工作不重試、逾時 30 秒，api 等候 `CRX_EGRESS_WAIT_SECONDS`（10 秒），job 在等候結束後很快過期，不會留下過時的登入工作。compose 的 worker 指令改為 `python -m app.worker` | 使用者需求「登入不可因推送忙碌而卡住」 |
| ★ 不送網址 | api 只送「來源 id + 用途（`oidc_discovery` / `oidc_jwks` / `oidc_token`）+ 參數」。worker 依該來源已存的設定與快取的 discovery 產生網址，再比對 allowlist（`app/egress/targets.py`：`{issuer}/.well-known/openid-configuration`、快取中的 `token_endpoint` 與 `jwks_uri`，scheme / 主機 / 埠 / 路徑必須完全相同）。client secret 由 worker 自己從 vault 讀取，不經 Valkey；只回傳 `id_token`，access / refresh token 都丟棄 | 使用者需求「依設定動態產生 allowlist，其他網址一律拒絕」 |
| 位址防護 | 解析出的位址只要有一個屬於 loopback、link-local（含 169.254.169.254）、multicast、unspecified、reserved、`fd00:ec2::254` 或 `CRX_DOCKER_NETWORK`，就拒絕（`egress_not_allowed`）。私有網段允許（客戶自建的 IdP）。連線改用解析後、已檢查過的 IP，Host 標頭與 TLS SNI 仍是原主機名稱（憑證照常驗證主機名稱），以防 DNS rebinding。不跟隨轉址，逾時 5 秒，回應最多 1 MiB。只允許 https；lab 可用 `CRX_SSO_ALLOW_INSECURE_HTTP` 放行 http | 與檢測功能相同的 SSRF 原則 |
| ★ 快取 | discovery 與 JWKS 存在 `idp_metadata_cache`：TTL 依 Cache-Control 的 `max-age`，限制在 5 分鐘到 24 小時，沒有時為 1 小時，`no-store` / `no-cache` 視為 5 分鐘。JWKS 遇到未知 kid 時強制重抓一次，且同一來源每 60 秒最多一次。issuer 變更時清除快取 | 使用者需求 |
| 錯誤 | 逾時 `sso_idp_timeout`；無法連線或 worker 不可用 `sso_idp_unreachable`；IdP 回應錯誤 `sso_idp_error`。登入頁顯示明確訊息並寫 `auth.login` 失敗稽核。設定頁的「重新取得設定」失敗時回 502 與同樣的代碼 | 使用者需求 |
| log | arq 會在 log 印出 job 參數（含授權碼與 PKCE verifier）和結果（ID Token）：登入佇列關閉結果 log（`log_results=False`），並以 filter 濾掉該 job 的 log 行；結果在 Valkey 只保留 30 秒 | 「任何 log 不得含密碼或機密」 |

### 識別優先登入與限流

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 登入頁 | `GET /api/auth/options` 只回 `{sso_enabled}`，不透露來源名稱或數量。沒有啟用中的來源時，維持帳號 + 密碼同一頁；有的話先輸入帳號或 Email，`POST /api/auth/discover` 回應改走密碼欄或某個來源（會顯示來源名稱與「前往登入」）。一律提供「改用密碼登入」 | 使用者需求；系統管理員緊急登入永遠可用 |
| ★ 判斷順序 | 帳號（帳號名稱，或 Email 在全系統唯一時）存在時：本機帳號 → 密碼；外部帳號 → 最近使用的綁定來源，沒有時依帳號 Email 的網域（2026-11-29 起再沒有時依所屬客戶的啟用中來源，見「介面修正」的「多 IdP 導向規則」）。帳號不存在時：識別值的 Email 網域屬於啟用中的來源 → 該來源（可自動建立）；其他情況 → 密碼。不存在的帳號與本機帳號的回應相同 | 使用者需求「依綁定或網域決定」。代價是已存在的外部帳號看得出是外部帳號（常見作法，有限流） |
| ★ 限流 | discover 依來源 IP 每分鐘 30 次（`CRX_DISCOVER_RATE_PER_MINUTE`），超過回 429 `rate_limited`，不累加任何帳號的錯誤次數。計數用 `rate_limit_counter`（`INSERT … ON CONFLICT DO UPDATE … RETURNING`，多個 api 實例共用）。一般查詢不寫稽核，每個時間窗第一次超過限制時寫一筆 `auth.discover.rate_limited` | 使用者需求 |
| 回應時間 | 每次查詢都執行同樣幾個查詢（帳號、網域、綁定、帳號網域），不做 argon2 | 使用者需求「回應時間不因帳號是否存在而明顯不同」 |

### 權限與畫面

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 權限 | 新增 `idp.manage`，給 system_admin 與 tenant_admin。客戶來源需要該客戶的整個客戶範圍（tenant-wide），系統層級來源需要平台範圍；範圍外一律 404 | 與密碼規則相同的範圍語意 |
| ★ 網域權限 | 只有系統管理員能設定允許的 email 網域，客戶管理員修改時回 403 `idp_domains_platform_only`；畫面上為唯讀並說明（使用者確認） | 防止某客戶搶先登記別人的網域，讓其他客戶的使用者被導到錯的 IdP |
| 啟用條件 | 必要設定（SAML：IdP Entity ID / SSO URL / 憑證、SP 憑證與私鑰；OIDC：issuer、client ID、client secret）都齊全才能啟用，否則 422 `idp_not_configured` 並列出欄位。新建立的來源預設停用 | 避免啟用一個無法登入的來源 |
| ★ 畫面位置 | ~~使用者頁改為兩個分頁籤（使用者確認）：~~「本機帳號」（`/admin/users`，原本的清單，外部帳號也列在這裡並以「帳號類型」欄區分）與「外部帳號來源」（`/admin/users/sources`）。來源詳細頁為 `/admin/users/sources/:idpId`，路徑導覽為「使用者 › 外部帳號來源 › 名稱」，點「外部帳號來源」會帶回原本的層級篩選。~~兩個分頁籤都在側欄選取「使用者」；沒有 `idp.manage` 時不顯示分頁籤。~~（2026-11-29 起改為側欄「使用者」子選單，見「介面修正」的「使用者子選單」）客戶詳細頁與系統設定不放 IdP | 使用者確認 |
| 角色對應 | 共用結構 `[{source, match: equals\|contains, value, role, site_id}]`。`source` 是 SAML 屬性或 OIDC claim 的名稱，日後也可以是 LDAP 群組或 RADIUS 屬性；只能對應客戶範圍的角色（不含 system_admin），site_admin 必須指定該客戶的 Site。自動建立帳號時套用所有符合的對應，都不符合時使用預設角色（唯讀 / 操作員 / 稽核員，預設唯讀） | 使用者要求角色對應做成各類型共用的結構 |
| 使用者頁 | 建立帳號可選帳號類型。外部帳號隱藏密碼與密碼規則欄位、Email 必填、角色不能選系統管理員。詳細頁對外部帳號新增「外部身分」分頁（表格 `user_identities`，可解除綁定），並隱藏重設密碼 | — |
| 表格 | 新表格 `identity_providers`、`user_identities` 沿用共用的欄位設定、固定欄與 `tableButton` 樣式（刪除、解除綁定為 danger） | 全站表格規則 |
| router-view key | 由「fullPath 去掉 query」改為 `route.path` | 回呼後移除網址上的 `#ticket=` 時不應重新掛載登入頁；原本的用意就是「以 path 為 key」 |

### 稽核

| 動作 | 內容 |
| --- | --- |
| `auth.login`（成功 / 失敗） | `details` 含 `provider`（saml / oidc）、`idp_id`、`idp_name`、`subject`；帳號不存在時 `tenant_id` 為來源的客戶，客戶稽核員看得到自己客戶的 SSO 失敗。原因代碼見上方各節 |
| `user_identity.create` / `user_identity.delete` | 首次登入綁定、管理員解除綁定 |
| `user.create` | 自動建立時執行者為 `sso:<來源名稱>`，`details` 含 `auto_created`、角色 |
| `idp.create` / `idp.update` / `idp.delete` / `idp.sp_key_rotate` / `idp.refresh` | 修改前後差異；機密只記名稱（`secrets_changed`）；憑證只記張數 |
| `auth.discover.rate_limited` | 每個時間窗第一次超過限制時記一筆 |

`details` 的鍵名避開會被遮蔽的字詞（`token`、`key`、`secret`、`code`…）。測試確認 client secret 與 SP 私鑰不會出現在 API 回應、稽核紀錄與 log（caplog DEBUG）中。

### 測試

自動化測試不依賴外部 IdP：

- 測試用的 IdP 金鑰與憑證在測試執行時以 `cryptography` 產生；SAML 回應以 xmlsec 簽章，OIDC ID Token 以 PyJWT 簽章（`backend/tests/sso_fixtures.py`）。repo 不放任何私鑰。
- OIDC 的 HTTP 由 respx 模擬：`InlineEgressClient` 在同一個程序內執行 worker 的處理器，resolver 固定解析到 203.0.113.10，所以測試也驗證了連線固定 IP，以及 Host / SNI 帶原主機名稱。
- 手動測試用的 Keycloak 放在 `lab/idp/`，不在正式 compose 內。realm 範本以環境變數帶入 client secret 與測試密碼。

### LDAP / RADIUS 擴充點（本次不實作）

| 擴充點 | 預留方式 |
| --- | --- |
| 來源資料表 | `tenant_idp.type` 加 `ldap` / `radius`，`app/sso/config.py` 加對應的設定與機密模型（例如 LDAP bind 密碼、RADIUS shared secret 放進 `secrets_enc`），再登記到 `CONFIG_MODELS` / `SECRET_MODELS` / `REQUIRED_SECRETS` |
| 登入頁 | 識別優先流程的「密碼欄」分支也會用於 LDAP / RADIUS：discover 改為回應「密碼欄 + 驗證來源」，由對應的 provider 驗證密碼 |
| Provider | 新增 provider 產生 `ExternalIdentity` 後交給 `ExternalSourceProvider`，綁定、自動建立、角色對應、網域檢查與 `login_flow` 都共用 |
| 代連 | `EgressTarget.kind` 已預留 `tcp`（LDAP）與 `udp`（RADIUS），`TARGET_BUILDERS` 依類型產生 allowlist，`HANDLERS` 依（類型, 用途）註冊；worker 的位址防護、登入佇列與錯誤代碼通用 |
| 角色對應 | `RoleMapping.source` 可以是 LDAP 群組或 RADIUS 屬性，比對與套用邏輯不變 |
| 帳號類型 | LDAP / RADIUS 帳號屬於外部帳號，自動排除在密碼規則與強制兩階段認證之外 |

### 延後項目

- 每次登入依角色對應同步角色（目前只在自動建立時套用）
- SAML Single Logout、IdP 發起的登入（IdP-initiated）、加密的 Assertion
- 從網址自動更新 SAML metadata
- 憑證到期與 IdP 故障的通知管道（等通知模組）
- 同一帳號短時間內多次 SSO 失敗時開事件（等 incident 模組）
- OIDC UserInfo 端點（目前只用 ID Token 的 claims）

## 介面修正（2026-11-29）

範圍：M1c 後手動驗證的回饋，包括：

- 全站按鈕外框規則；
- 整頁版面延伸到底與 sticky 側欄；
- 側欄「使用者」子選單；
- 收合按鈕移到頂欄並存成個人偏好；
- 登入頁 SSO 步驟的按鈕；
- 多 IdP 的導向規則與公用信箱網域。

> 標 ★ 的項目屬於設計面的變更或補充，應依本文件「治理決策（2026-12-02）」D4 的分類決定後續處理：
>
> - 系統設計類：經正式核准後同步至原始設計 v5。
> - Design System 類：同步至正式 Design System。
> - 純實作類：保留於實作決策或對應技術文件。
> - 尚待確認的項目：維持待確認，不自行同步或推定。
>
> Repository 的 `docs/design.md` 是原始設計的匯出副本，不直接手動修改。
>
> 本章是 P1 跨功能 UI Polish（PR #15），不是新的 Milestone（治理決策 D1）。

### 全站按鈕樣式

> 本節「除主要按鈕與文字連結外一律外框」的原則已由治理決策 D5 取代：Design System v1.3 是正式 UI 規範，次要、文字、危險按鈕依 DS 定義的情境使用，ActionButton 也依 DS 情境使用；表格內按鈕規則不變。目前的程式、`pages.spec.ts` 的檢查、CLAUDE.md 與 README 仍照本節運作，待另案修改。本節保留作歷史紀錄。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 規則 | 除了實心的主要按鈕（`type="primary"`）與真正的文字連結（`RouterLink` / `.crx-link`），所有按鈕都有可見外框：一律用 `components/ActionButton.vue`（ghost + 實際色碼）。一般操作（新增、編輯、重設、複製、停用 / 啟用、解鎖、取消…）用 accent 外框與文字；危險操作（刪除、移除、解除綁定、清除機密）加 `danger`，用 status-critical。M1d 的表格按鈕規則擴充為全站：`TableActionButton` 改為 tiny 尺寸的 `ActionButton`，`tableButton()` 不變。不再使用 text、quaternary、secondary、tertiary、dashed，以及 warning / success / error 的 ghost 按鈕 | 使用者需求：手動驗證時發現無外框的按鈕（IdP 詳細頁的「加入對應」「移除」、各頁的「新增」「重設」、對話框的次要按鈕）看不出可以按 |
| 導覽用途 | 只是換頁的按鈕改為文字連結：使用者詳細頁的「以此帳號為執行者 / 對象查稽核」（原本是 `router-link` 包 `n-button text`）。403 頁的「回首頁」改為主要按鈕 | 連結就該是連結；不在 `<a>` 裡放 `<button>` |
| 確認對話框 | 一律經 `composables/useConfirmDialog.ts`：「取消」帶 `negativeButtonProps`（ghost、accent、`crx-action-button`），確認鈕為實心（一般操作 primary，`danger: true` 時 error）。不再直接呼叫 `useDialog()` | Naive UI 對話框的次要按鈕預設無 accent 外框 |
| ★ 例外（白名單） | 只有頂欄的三個圖示按鈕：側欄收合（`SiderToggle.vue`）、主題切換（`ThemeSwitcher.vue`，登入頁右上角也用同一個元件）、使用者選單（`AppUserMenu.vue`）。維持 quaternary，class `crx-toolbar-button`；hover 時 `bg-300` 底色（`naive.ts` 的 `colorQuaternaryHover`），鍵盤 focus 時顯示 `focus-ring`，並以 `ToolbarTooltip` 顯示說明（「收合側欄 / 展開側欄」「切換主題」「使用者選單」；下拉選單打開時隱藏 tooltip）。不得新增頂欄以外的例外 | 使用者確認：玻璃頂欄上的工具列圖示，形狀本身可辨識 |
| 自動檢查 | `pages.spec.ts` 的 `buttons`：<br>① 靜態掃描所有 `.vue` 的 `<n-button>` 開頭標籤，必須是 `type="primary"` 且不帶無外框屬性或 `:type`。`ActionButton.vue` 本身與白名單 `BUTTON_EXCEPTIONS`（檔案、數量、理由）除外，白名單內的按鈕必須帶 `crx-toolbar-button` 並有 tooltip，`crx-toolbar-button` 不得出現在其他檔案。<br>② `.ts` 不得以 `h(NButton` 建立按鈕。<br>③ `useConfirmDialog.ts` 以外不得呼叫 `useDialog()` / `dialog.warning(…)`。<br>④ 每個路由頁面與 App shell 掛載後，每個 `button.n-button` 都必須是實心主要按鈕、`crx-action-button` + ghost，或 `crx-toolbar-button`。Naive UI 在自己的元件內畫的按鈕（InputNumber 的 +/-、日期面板）不檢查，這些不是我們寫的，靜態掃描已涵蓋我們寫的每個按鈕 | 避免再發生 |

### 整頁版面與側欄

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 外框高度 | App shell 不再用 Naive UI 的 Layout（`n-layout` 有自己的捲動容器，搭配 `height: 100%` 時背景只到第一個畫面）。改為一般元素 `div.app-shell > header.app-header + div.app-body > aside.app-sider + main.app-main`：`.app-shell` 為 flex 直排、`min-height: 100vh`（另給 `100dvh`），背景（`bg-000` + 品牌光暈）畫在外框上，內容不足一頁時也延伸到視窗底部。登入頁沒有頂欄，`.login-page` 自己 `min-height: 100vh`；TOTP 設定頁（受限 session、無側欄）與 403 頁都在外框內 | 使用者需求「整頁風格延續到底」 |
| ★ 捲動 | 改為整頁（window）捲動：頂欄 `position: sticky; top: 0`；側欄 `position: sticky; top: var(--crx-header-height)`、高 `calc(100vh - var(--crx-header-height))`、自己捲動（`overflow: hidden auto`），內容捲動時側欄不動。`.app-body` 以 `align-items: flex-start` 讓側欄不被內容撐高（否則 sticky 無效）。捲動位置的記憶與還原改用 `window.scrollY` / `window.scrollTo` | 使用者需求 |
| ★ 收合按鈕 | 移到頂欄最左側、Logo 之前（漢堡圖示 `Menu2`，`aria-expanded` / `aria-controls`），任何頁面長度都在固定位置；移除分隔欄中間的收合按鈕（Naive UI `show-trigger`）。只有顯示側欄時出現 | 使用者需求 |
| 收合偏好 | `app_user.preferences.sidebar_collapsed`（布林，預設 false，`StrictBool`，不合法的存值退回預設），沿用 M1e 的偏好 API 與「不寫稽核」例外；只存在帳號，不寫 localStorage（登入頁沒有側欄）。寬螢幕的切換會存回帳號；窄螢幕（≤ 768px）維持原本行為：預設收合、換頁後再收合，切換不存 | 使用者需求；手機上的臨時展開不應改掉桌面的設定 |
| 測試 | `src/layout.spec.ts` 從 `App.vue` / `LoginView.vue` 原始碼讀出 CSS 規則（happy-dom 不套用 SFC 樣式），檢查外框 `min-height: 100vh`、頂欄與側欄的 sticky 與高度、登入頁 `min-height: 100vh`、不再有 `n-layout`。`pages.spec.ts` 檢查已登入、TOTP 設定、403、登入頁都在 `.app-shell` 內，有無側欄與收合按鈕正確，沒有 Naive UI 的分隔欄按鈕；收合按鈕在 Logo 之前，點擊後收合並 `PATCH {sidebar_collapsed: true}`；偏好為收合的帳號載入即收合 | 不用無頭瀏覽器 |

### 使用者子選單

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 選單 | 取代 M1c「畫面位置」的分頁籤：側欄「使用者」為可展開的群組，子項目依序為「本機帳號」（`/admin/users`，`user.read`）、「外部帳號來源」（`/admin/users/sources`，`idp.manage`）、「密碼規則」（`/admin/password-policies`，`password_policy.manage`，從頂層移入）。子項目各依權限顯示，沒有任何子項目時不顯示群組。移除 `UsersTabs`。`users` 路由的 `meta.title` 改為「本機帳號」，`user-sources` 不再有 `meta.parent` | 使用者需求 |
| 結構 | `src/router/menu.ts` 的 `MENU` 可放群組 `{key, title, icon, children}`；群組不是路由。`MENU_NAMES` 含所有子項目，`groupOf(name)` 查頁面所屬群組 | 層級仍只定義一次 |
| 展開 | `expanded-keys` 受控：目前頁面所屬的群組自動展開；使用者手動展開 / 收合的狀態保留 | 使用者需求 |
| 選取標示 | 子項目沿用「[ ]」（同一組 CSS 規則，左右各內縮 8px）。收合成圖示列時，滑過「使用者」以 Naive UI 內建的浮出選單顯示子項目；看不到子項目時，由群組本身（`--child-active`）顯示「[ ]」，浮出選單中的目前頁面也有「[ ]」（`dropdown-props` 的 class `app-sider-popup`） | 使用者需求 |
| ★ 路徑導覽 | 群組內的頁面前面加上群組名稱：「使用者 › 本機帳號 › 名稱 (帳號)」「使用者 › 外部帳號來源 › 名稱」「使用者 › 密碼規則」。群組不是頁面，這一節是純文字（不可點、不是目前層級，沒有 hover）；所以群組內的選單頁本身也顯示路徑導覽 | 使用者需求 |

### 側欄目前路徑與分支線（2026-11-30）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 目前路徑 | 選取項目（文字、圖示）與有子項被選取的父選單（文字、圖示、展開箭頭）一律用 `accent`，含 hover 與收合狀態，取代 Naive UI 預設的 primary 紫。由 `naive.ts` 的 Menu 覆寫（`item*Active*`、`item*ChildActive*`、`arrow*Active*`）；收合時的浮出選單用 `Menu.peers.Dropdown` 覆寫。收合的圖示 Naive UI 只給一個顏色，目前項目另以 CSS 指定 | 使用者回饋 |
| ★ 選取底色 | 新增 token `nav-selected-bg`：深色 `#2c1f53`、淺色 `#efe7fd`。用於選取項目、收合時的圖示（含有子項被選取的群組）與浮出選單的目前頁面；選取項目 hover 時不變，其他項目 hover 維持 `bg-200`。深色採使用者指定的色碼（brand-violet 25% 疊在 bg-100 上實際為 `#382f56`，較亮）；淺色取品牌紫 12%，因為 25%（`#decefa`）上的 accent 文字只有 3.88:1 | 使用者回饋；對比：accent 在 `nav-selected-bg` 上深色 10.69、淺色 4.75 |
| 分支線 | 展開的子選單以 CSS 偽元素畫 1px `ink-faint` 線：`::before` 為垂直線（往上多 6px 接過項目間距，最後一項只到中線），`::after` 為水平線；父選單列另有一段從圖示下方到列底。選 `ink-faint` 是因為 `hairline` 在玻璃底上幾乎看不見。線畫在選取底色之上、不攔截點擊。浮出選單不在 `.app-sider` 內，所以沒有分支線 | 使用者回饋；不用文字字元才能對齊 |
| 測試 | `tokens.spec.ts`、`naive.spec.ts`：accent 在 `nav-selected-bg`、`bg-100`、`bg-200` 上 ≥ 4.5:1，「[ ]」≥ 3:1，兩個主題都算。`layout.spec.ts` 檢查分支線與收合的 CSS 規則；`pages.spec.ts` 檢查這些規則依附的 DOM 結構、垂直線位置等於圖示中心（42px），以及浮出選單不在側欄內、目前頁面有標示 | happy-dom 不套用 SFC 樣式，實際畫面由手動檢查 |

### 路徑導覽的字級、底色與外框（2026-11-30）

> 對應待確認事項 Q-23，仍待確認；目前畫面維持不變，但不視為規格決定（治理決策 D6）。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 尺寸 | 取代「介面通用改善」的「樣式：箭頭色塊」中的尺寸：字級 `body`（15px），高 28px，箭頭寬 9px（原 24px 高配 8px，等比例為 9.33），左右內距各等比例放大（左 14px、右 9px，另加箭頭寬） | 使用者回饋 |
| ★ 底色 | 目前這一層：深色主題改為 `primary` 底、`on-primary` 白字（原為 accent 底、bg-000 字）；淺色主題維持 `accent` 底、白字。上層與群組層不變（`bg-300` 底、`ink-muted` 字，hover / focus 文字 `accent`） | 使用者回饋；白字在兩個底色上都是 5.70:1 |
| ★ 外框 | 新增 token `crumb-border`：深色 `#c9b5ff`（淺紫，只用在上層與群組層），淺色 `#240054`（深紫，所有色塊）。淺色選這麼深，是因為目前層的底就是品牌紫：要對它達到 3:1，框線必須很深（`#5b21b6` 只有 1.58:1） | 使用者要求對相鄰底色 ≥ 3:1；深色：bg-300 8.85、bg-000 11.21、primary 3.13；淺色：bg-300 13.80、bg-000 16.00、accent 3.06 |
| 作法 | 兩層形狀疊加：`::before` 為框色、`::after` 為底色並內縮 1px，各自以 `clip-path` 切形。斜邊的框線寬度要量垂直距離，所以內層的箭頭與凹口另外位移（`--crumbs-rise`、`--crumbs-lean`）。深色目前層不畫框：框色設成與底色相同。色塊本身不裁切，focus 外框完整；顯示 focus 外框的色塊提到最上層，不被相鄰色塊蓋住 | 一般 border 不會沿著 `clip-path` 走 |
| 測試 | `AppBreadcrumb.spec.ts` 從原始碼讀出顏色與 polygon：文字 ≥ 4.5:1、外框對 bg-300、bg-000 與目前層底色 ≥ 3:1（兩個主題），並計算內外兩層每一邊的距離都是 1px（第一塊與有凹口的色塊） | — |

### 登入頁 SSO 步驟

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 按鈕 | 「前往登入」維持主要按鈕（block）；「改用密碼登入」「更換帳號」為兩個外框的 `ActionButton`，並排一列（`grid` 兩欄、間距 `space-3`），與主要按鈕間距 `space-3`；寬度 ≤ 640px 改為上下排列。密碼步驟的「更換帳號」與 TOTP 步驟的「返回」同樣改為外框按鈕，與主要按鈕間距 `space-3` | 使用者需求 |
| 多個來源 | 回應為 `sso_choice` 時，以單選清單列出來源名稱（預設選第一個），再按「前往登入」 | 只有一個主要按鈕 |

### 多 IdP 導向規則

> 下表「登入時的網域檢查」與原始設計 v5「email 網域必須屬於該客戶登記的網域」不同；是否為正式核准的規格變更待確認，不回寫 v5（治理決策 D4，Q-39）。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 判斷順序 | `POST /api/auth/discover`：<br>① 帳號存在（帳號名稱，或 Email 在全系統唯一時）：本機帳號 → 密碼。外部帳號 → 最近使用的綁定來源（啟用中）；沒有綁定時 → 本客戶內擁有帳號 Email 網域的來源；再沒有時 → 所屬客戶的啟用中來源（平台帳號為系統層級來源）：一個就直接導向（`sso`），多個就回 `sso_choice` 並以 `idps` 列出（依名稱排序，最多 20 個），沒有則為密碼。<br>② 帳號不存在：識別值的 Email 網域屬於啟用中的來源 → 該來源。<br>③ 其他 → 密碼 | 使用者需求：不同客戶各有 OIDC / SAML 時依網域導向；已存在但未綁定的外部帳號依所屬客戶的來源決定 |
| ★ 不洩漏 | 回應只含被選中的來源（一個，或該帳號所屬客戶的多個），不會出現其他客戶的來源名稱或 id。即使帳號 Email 落在其他客戶的網域，也只看本客戶的來源。帳號不存在時只依網域（全系統唯一）導向 | 不讓其他客戶的 IdP 名稱外流 |
| 回應時間 | 每次都執行同樣的查詢（帳號、網域、綁定、帳號網域、本客戶來源清單；不存在的帳號以不存在的 id 代入） | 沿用 M1c「回應時間不因帳號是否存在而明顯不同」 |
| ★ 登入時的網域檢查 | 取代 M1c「帳號對應」的「每次登入都檢查網域」：來源的允許網域只用於 ③ 自動建立。已綁定的帳號（依 subject）與管理員在來源所屬客戶內預先建立的外部帳號（首次以 Email 綁定），不論 Email 網域都可登入；自動建立時 Email 網域必須屬於該來源，否則 `sso_email_domain_not_allowed`。斷言沒有 Email 時，未綁定的帳號登入失敗（`sso_email_missing`） | 使用者確認：公用信箱網域不能是任何來源的網域，若每次都檢查，預建的 gmail 帳號將永遠無法登入。跨客戶綁定仍由「同客戶」查詢條件與 DB trigger 擋下 |
| 同一網域 | 一個網域只屬於一個來源（`tenant_idp_domain.domain` 為主鍵，API 回 409 `idp_domain_taken`），客戶之間、客戶與系統層級之間都一樣。新增測試涵蓋跨客戶、跨層級與直接寫入 DB 的情況 | 既有規則，補測試 |
| 已知限制 | 同一個 Email 在多個客戶都有帳號時（Email 只在同客戶內唯一），以 Email 查不到唯一帳號，會走 ② / ③；此時請以帳號名稱登入 | 不能依 Email 猜是哪個客戶 |

### 公用信箱網域

> 原始設計 v5 沒有公用信箱網域的規則；本節與「登入時的網域檢查」一起，是否為正式核准的規格變更待確認，不回寫 v5（治理決策 D4，Q-39）。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 設定 | 系統設定 `public_email_domains`（清單，最多 200 個；儲存時以 IDNA 正規化、去重、排序）。預設：126.com、163.com、aol.com、gmail.com、gmx.com、googlemail.com、hotmail.com、icloud.com、live.com、mac.com、mail.com、me.com、msa.hinet.net、msn.com、outlook.com、proton.me、protonmail.com、qq.com、yahoo.com、yahoo.com.tw、yandex.com、ymail.com。存值格式不對時退回預設。系統設定頁以多行輸入框編輯（一行一個），依內容比較是否有變更 | 使用者需求「清單可在系統設定調整」 |
| ★ 交叉檢查 | 來源的允許網域不可包含公用信箱網域：422 `{"code": "idp_domain_public", "domains": [...]}`，失敗稽核的 `details.domains_public` 記錄網域。已是某個來源允許網域的網域不可加入清單：422 `{"code": "public_domain_in_use", "domains": [...]}`。前端錯誤訊息直接列出網域 | 公用網域的任何使用者都會被導到、或自動建立在同一個客戶 |
| 使用方式 | 這類使用者須由管理員預先建立外部帳號（填 Email），首次經該客戶的來源登入時以 Email 綁定，之後依 subject 登入 | 使用者需求 |
| 稽核 | 沿用 `settings.update`，`details.changes.public_email_domains` 記錄前後清單；內容相同（順序、大小寫不同）不算變更 | — |

## 治理決策（2026-12-02）

專案負責人核准的治理決策 D1～D8，處理 Milestone 歸屬、設計文件權威、按鈕規範、發版與進度紀錄。外部規劃文件（`04_ROADMAP_AND_DECISIONS.md`）以 R-1～R-8 記錄同一組決策；文中的 Q 編號是該文件的待確認事項編號。

本次只更新文件，不修改程式、CLAUDE.md、Claude Code 設定與 design.md。

### D1 Milestone 與 PR 歸屬

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 正式規劃 | 以 P1～P5、M0～M8 為準；Repository 實作進度與正式 Milestone 驗收狀態分開記錄（見 D8） | 避免把實作分段或修正 PR 當成新的 Milestone |
| M1a | 是 M1 的 Repository 實作細分，不升格為獨立 Milestone | — |
| PR #15 | 記錄為 P1 跨功能 UI Polish，不建立新 Milestone | 內容是 M1c 後手動驗證的介面回饋，跨多個既有功能 |

| PR | 歸屬 |
| --- | --- |
| #1 | M0 |
| #2 | 發版 v0.1.0 |
| #3 | CI（release-please 起始版本） |
| #4、#8、#10 | 文件 |
| #5 | M1（M1a 實作） |
| #6 | M1b |
| #7 | 發版 0.2.0（未合併，見 D7） |
| #9、#11 | M1e |
| #12 | M1d |
| #13 | M1f |
| #14 | M1c |
| #15 | P1 跨功能 UI Polish |

### D2 Connector 與 Postcheck

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| Postcheck 的位置 | Postcheck 是 crx-agent 工作流程的步驟；不要求每個 Connector 都實作 `postcheck()` | 推送後的確認以 TLS 實測為主，不屬於設備溝通 |
| 分工 | crx-agent 協調推送、Precheck、Postcheck；Connector 負責與設備溝通，以及必要的設備狀態讀回；TLS Probe（`app/probe`）負責實際的 TLS 檢測 | 確認邏輯集中，各 Connector 只處理設備差異 |
| 仍待確認 | Precheck 的具體介面、設備狀態讀回的方法（Q-01 只部分決定，不標為已解決） | — |
| 尚未同步 | CLAUDE.md 列出的 Connector 七個方法（含 `postcheck`）尚未依本決策修改，另案處理 | 本次不修改 CLAUDE.md |

### D3 crx-agent 程式位置

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| M4 初期 | 放在 `backend/app/agent` | 模式 A 內建於 worker，先與後端同一個專案 |
| 相依限制 | 不直接依賴 API 路由與資料庫；與 Connector（`app/connectors`）、TLS Probe（`app/probe`）維持模組邊界 | 中控台與 crx-agent 只透過工作協定溝通，日後才能獨立部署 |
| 獨立 package | M5（模式 B 客戶端 crx-agent）時再評估是否抽成獨立 package | — |

### D4 設計文件權威來源

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 權威順序 | ① 原始設計 v5 是系統設計基準；② 專案負責人正式核准的後續決策，在其適用範圍內優先於原始設計的舊文字；③ 尚未核准或互相矛盾的事項，暫停相關實作並提出確認；④ Repository 現況不自動等於正式規格 | 實作過程中的決定不能自動成為規格 |
| design.md | repo 的 `docs/design.md` 是原始設計的匯出副本（目前為 v4），不直接手動修改；正式核准後才經匯出程序更新 | 單一來源 |
| ★ 項目 | 本文件的 ★ 項目分成「系統設計」「Design System」「純實作」三類；無法判斷的標「待確認」。系統設計類經正式核准後才回寫原始設計 | 不同類別的變更，回寫的文件不同 |
| 不自行回寫 | xmlsec wheel（Q-38）與 Email 網域檢查、公用信箱網域（Q-39）兩項實作差異，尚未確認是否為正式核准的規格變更，不回寫原始 v5 | — |

#### ★ 項目分類

「v5 同步狀態」只用下列四個值，2026-12-02 已逐列對照原始設計 v5 本文：

- **已同步至 v5**：v5 本文有對應規則，附 v5 行號。
- **僅 v4 有記載**：只出現在 repo 的 v4 匯出副本。
- **v5 未記載（已核對）**：核對過 v5 本文，找不到對應規則。
- **v5 未核實**：尚未核對。

「已同步至 v5」只表示 v5 有對應的規則；實作細節（端點、資料結構、鍵名）v5 通常沒有寫，屬於純實作。

| 章節 | 議題 | 分類 | v5 同步狀態 |
| --- | --- | --- | --- |
| M1b | 稽核存取紀錄 | 系統設計 | 已同步至 v5（L424–433、L703；`filter_hash`、advisory lock、紀錄歸屬為純實作） |
| M1b | 系統設定 `audit_log_read_access` | 系統設計 | 已同步至 v5（L431、L703） |
| M1b | CSV 匯出 | 系統設計 | 已同步至 v5（L434；端點、CRLF、快照一致性、名稱欄位為純實作） |
| M1e | 個人偏好（API、不寫稽核的例外） | 系統設計 | v5 未記載（已核對；L300 只寫主題可切換，L434 只寫欄位設定存在個人偏好） |
| M1d | 用語「密碼規則」 | 系統設計 | 已同步至 v5（L438–440） |
| M1d | 用語「兩階段認證」 | 系統設計 | 已同步至 v5（L451、L458） |
| M1d | tenant 政策下限 | 系統設計 | 已同步至 v5（L455） |
| M1d | 下限在執行時也成立 | 系統設計 | 已同步至 v5（L455） |
| M1d | 登入時檢查現有密碼 | 系統設計 | 已同步至 v5（L457） |
| M1d | 規則項目 `check_username` | 系統設計 | 已同步至 v5（L449） |
| M1d | 規則項目 `require_totp` | 系統設計 | 已同步至 v5（L451） |
| M1d | 先改密碼 | 系統設計 | 已同步至 v5（L458） |
| M1d | 複製規則 | 系統設計 | 已同步至 v5（L460） |
| M1d | 表格內的操作按鈕 | Design System | v5 未記載（已核對） |
| M1d | 每列一行 | Design System | v5 未記載（已核對；L300 只寫列高 32px） |
| M1d | 複製使用者 | 系統設計 | 已同步至 v5（L460） |
| M1d | 解鎖 | 系統設計 | 已同步至 v5（L460） |
| M1d | 登入頁主題（localStorage） | 純實作 | v5 未記載（已核對） |
| M1d | 表格欄位偏好存放 | 系統設計 | 已同步至 v5（L434 只寫設定存在個人偏好；資料結構為純實作） |
| M1d | CSV 欄位可選 | 系統設計 | 已同步至 v5（L434） |
| 介面通用改善（M1f） | 路徑導覽層級定義 | Design System | v5 未記載（已核對；L672 只列「路徑導覽」為 P1 範圍） |
| 介面通用改善（M1f） | 路徑導覽樣式：箭頭色塊 | Design System（Q-23 待確認） | v5 未記載（已核對） |
| 介面通用改善（M1f） | 回上一層保留狀態 | Design System | v5 未記載（已核對） |
| 介面通用改善（M1f） | 全站表格欄位設定的套用範圍 | Design System | v5 未記載（已核對；L672 只列「表格欄位設定」為 P1 範圍） |
| 介面通用改善（M1f） | 固定欄 | Design System | v5 未記載（已核對） |
| 介面通用改善（M1f） | 側欄選取項目「[ ]」 | Design System（Q-20 待確認） | v5 未記載（已核對） |
| 介面通用改善（M1f） | Logo 改用 SVG | Design System | v5 未記載（已核對） |
| M1c | 帳號類型 | 系統設計 | v5 未記載（已核對） |
| M1c | 本機與外部帳號不混用 | 系統設計 | v5 未記載（已核對） |
| M1c | `system_admin` 只能是本機帳號 | 系統設計 | v5 未記載（已核對；L415 只規定系統管理員保留本機登入） |
| M1c | MFA | 系統設計 | 已同步至 v5（L413、L440） |
| M1c | 單一資料表 `tenant_idp` | 系統設計 | v5 未記載（已核對；L142 有 `tenant_idp`、L709 有來源類型欄位，`config`、`secrets_enc` 的結構沒有寫） |
| M1c | 一次性票交接 | 系統設計 | v5 未記載（已核對） |
| M1c | xmlsec 系統套件 | 待確認（Q-38） | v5 未記載（已核對），且與 L418 不同 |
| M1c | Worker 代連 | 系統設計 | 已同步至 v5（L602、L709） |
| M1c | 專用佇列 | 系統設計 | v5 未記載（已核對） |
| M1c | 不送網址（allowlist） | 系統設計 | 已同步至 v5（L602、L709 只寫原則；產生方式為純實作） |
| M1c | 快取 | 系統設計 | v5 未記載（已核對） |
| M1c | 識別優先登入頁 | 系統設計 | 已同步至 v5（L709 只寫原則） |
| M1c | 判斷順序 | 系統設計 | v5 未記載（已核對） |
| M1c | 限流 | 系統設計 | v5 未記載（已核對） |
| M1c | 網域權限 | 系統設計 | v5 未記載（已核對） |
| M1c | 畫面位置 | Design System | v5 未記載（已核對） |
| 介面修正（P1 UI Polish） | 全站按鈕樣式（規則、例外白名單） | Design System（已由 D5 取代） | v5 未記載（已核對） |
| 介面修正（P1 UI Polish） | 外框高度、整頁捲動、收合按鈕 | Design System | v5 未記載（已核對） |
| 介面修正（P1 UI Polish） | 使用者子選單、群組路徑導覽 | Design System | v5 未記載（已核對） |
| 介面修正（P1 UI Polish） | 側欄目前路徑、選取底色 `nav-selected-bg` | Design System（Q-20 相關） | v5 未記載（已核對） |
| 介面修正（P1 UI Polish） | 路徑導覽尺寸、底色、外框 `crumb-border` | Design System（Q-23 待確認） | v5 未記載（已核對） |
| 介面修正（P1 UI Polish） | 多 IdP 判斷順序、不洩漏 | 系統設計 | v5 未記載（已核對） |
| 介面修正（P1 UI Polish） | 登入時的網域檢查 | 待確認（Q-39） | v5 未記載（已核對），且與 L407 不同 |
| 介面修正（P1 UI Polish） | 公用信箱網域（設定、交叉檢查；含 M1b「系統設定」表的 `public_email_domains` 列） | 待確認（Q-39） | v5 未記載（已核對） |

### D5 按鈕規範

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 正式規範 | Design System v1.3（`docs/ui/components/Button.md`）是正式 UI 規範：主要、次要、文字、危險四種按鈕依 DS 定義的情境使用 | — |
| ActionButton | 依 DS 情境使用，不強制所有按鈕都有外框 | — |
| 表格內按鈕 | 維持原本一致的規範（`tableButton()`，tiny 外框；一般操作 accent、危險操作 status-critical） | DS 的表格內按鈕規則與既有實作相同 |
| 取代 | 「介面修正（2026-11-29）」的「全站按鈕樣式」一律外框的原則由本決策取代 | — |
| 尚未同步 | CLAUDE.md 的按鈕規則、`pages.spec.ts` 的按鈕檢查、README 的按鈕說明與現有畫面，都仍照舊規則運作，另案修改 | 本次只更新文件 |

### D6 路徑導覽與側欄

> 2026-12-12 起由「UI v2：Design System v2 改版」的「Q-20、Q-23 與 D6」取代。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 待確認 | Q-20（側欄選取標示）、Q-23（路徑導覽樣式）繼續待確認 | — |
| 不修改 | 不修改 Design System，也不修改目前的 UI 樣式；目前的「[ ]」與 Powerline 箭頭色塊不視為規格決定 | 等待專案負責人決定 |

### D7 Release 0.2.0（PR #7）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 合併 | PR #7 暫不合併，保留 0.2.0 版本號 | — |
| Release Notes | M1a（PR #5）必須補進 Release Notes；優先使用 Release Please 的正式機制，不手動修改 CHANGELOG.md | CHANGELOG.md 由 release-please 產生 |
| `BEGIN_COMMIT_OVERRIDE` | 先查明 PR #5 的合併方式：只有 Squash Merge 才考慮在 PR #5 說明加入此區塊；一般 Merge 不得使用。目前依據：merge commit `4612fd3` 只有一個 parent、PR 的 3 個 commit 合成 1 個、repo 只允許 squash merge，判斷為 Squash Merge。實際採用哪種做法仍待確認（Q-40） | — |
| CI | 進入合併審查前，PR CI 必須實際執行並通過 | — |
| 目前狀態（2026-12-02） | PR #7 為 OPEN，沒有任何 CI check；Release Notes 列出 #6、#9、#11～#15，缺 #5。沒有 check 的原因推測是 release-please 以 `GITHUB_TOKEN` 開的 PR 不會觸發其他 workflow，尚未確認；M1a 沒有列入的原因已無法從 workflow log 查到 | — |
| 本次範圍 | 只記錄處理原則：不修改 GitHub PR、不觸發 Release Please、不合併任何 PR | — |

### D8 Repository 實作進度

三種狀態分開記錄，彼此不互相推導：

- **程式碼已存在**：repo 中有對應的程式。
- **已合併 main**：經 PR 合併到 main。
- **Milestone 已驗收**：只依文件明載，或專案負責人依完成判準確認。PR 合併、CI 通過、發版都不會自動改變這一欄。

依據：2026-12-02 檢查 main、本機與遠端分支，以及全部 PR（#1～#15）。

> 本表為 2026-12-02 的基準快照，之後不再更新；後續進度見 [status.md](status.md)。

| 項目 | 程式碼是否存在 | 已合併 PR | 發版狀態 | Milestone 驗收 | 規格／排程狀態 |
| --- | --- | --- | --- | --- | --- |
| M0 | 是 | #1（2026-11-24） | 已發版 v0.1.0 | 已完成（文件明載：指引 Step 4-7） | 已定義 |
| M1（M1a） | 是 | #5（2026-11-25） | 未發版（0.2.0 PR #7 未合併，且其 notes 缺 M1a） | 未確認 | 已定義 |
| M1b | 是 | #6 | 未發版（列在 PR #7） | 未確認 | 已定義 |
| M1e | 是 | #9、#11 | 未發版（列在 PR #7） | 未確認 | 已定義（以 DS v1.3 為準） |
| M1d | 是 | #12 | 未發版（列在 PR #7） | 已完成（文件明載：設計 v5 決策表） | 已定義 |
| M1f | 是 | #13 | 未發版（列在 PR #7） | 未確認 | 已定義（路徑導覽樣式 Q-23） |
| M1c | 是 | #14 | 未發版（列在 PR #7） | 未確認 | 已定義 |
| P1 UI Polish（不是 Milestone） | 是 | #15 | 未發版（列在 PR #7） | 不適用 | — |
| M2 憑證庫 | main 與各分支、PR 皆未發現（沒有憑證相關資料表與模組） | 無 | — | 未確認 | 已定義 |
| M3 檢測 | main 與各分支、PR 皆未發現（沒有 `app/probe`） | 無 | — | 未確認 | 已定義；執行位置待確認（Q-31） |
| M4 推送框架 | main 與各分支、PR 皆未發現（沒有 `app/connectors`、`app/agent`） | 無 | — | 未確認 | 已定義；Connector 介面部分決定（Q-01、D2）；程式位置見 D3 |
| M5 業務服務 | 未確認（main 沒有相關模組，但證據不足以判定實作進度） | 無 | — | 未確認 | 已定義；API 路徑待實機驗證 |
| M6 其餘設備 | main 與各分支、PR 皆未發現 | 無 | — | 未確認 | 部分定義：FortiClient EMS 未決（Q-06） |
| M7 營運功能 | M7 本身未發現；範圍內部分項目已由其他 Milestone 實作（稽核 Log 查詢於 M1b、scheduler 骨架於 M0） | 無 | — | 未確認 | 已定義；與設計 v5 P5 的範圍差異待確認（Q-29） |
| M8 設備模式 | main 與各分支、PR 皆未發現 | 無 | — | 未確認 | 選擇性項目，尚未排程（指引標 P6，Q-07） |

## Claude Code 設定（Phase 2C，2026-12-02）

範圍：依治理決策 D1～D8 整理 Claude Code 的共用設定、規則、Skills 與文件索引。不修改業務程式碼、測試與 design.md。對應外部整理文件的 Q-09、Q-41。

### 設定與分工

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| CLAUDE.md | 只放每次都需要的核心內容與指向：權威順序（D4）、正式規格與現況的區分（D8）、常用指令（與 CI 一致）、架構規則、按鈕（D5）、工作方式。不存在的路徑標 Planned。D2（Connector 不必實作 `postcheck()`）與 D5（按鈕依 DS v1.3）的 CLAUDE.md 部分在此同步 | D2、D5 原本註記「CLAUDE.md 另案修改」 |
| 規則 | `.claude/rules/`：`security.md`、`git-workflow.md` 沒有 paths，每次載入；`backend.md`（`backend/**`）、`frontend.md`（`frontend/**`、`docs/ui/**`）、`connectors.md`（connectors、agent、probe 等 Planned 路徑）只在讀寫對應檔案時載入。內容不重複，CLAUDE.md 只留一行指向 | 減少每次載入的內容，同一條規則只維護一處 |
| Skills | `/start-milestone`、`/verify-milestone`、`/finish-milestone`，都設 `disable-model-invocation: true`，只能由使用者呼叫；不設 `allowed-tools`，不額外放寬權限。`/finish-milestone` 只整理，commit、push、開 PR 要等使用者明確同意 | 使用者確認 |
| 共用與個人設定 | 共用的 `.claude/settings.json` 只放全員適用的安全底線，以及寫成完整指令的驗證命令：`uv run pytest -m "not lab"`、`uv run ruff check .`、`uv run ruff format --check .`、`uv run mypy app`、`npm run lint`、`npm run test`、`npm run typecheck`、`npm run build`。不用萬用字元，所以 `--fix` 之類的自動修正與實驗室測試都不在 allow 範圍內。這些是驗證命令，不是完全唯讀：pytest 會產生快取並以 Docker 啟動測試資料庫，`npm run build` 會產生 `dist/`。git status / diff / log / show 由 Claude Code 內建的唯讀指令判斷處理，不另設 allow。git add、commit、push、`gh pr create`、docker compose 等便利性的 allow 留在個人的 `settings.local.json`（不進版控，已加入 `.gitignore`） | 使用者確認 |
| 實驗室測試 | `backend/pyproject.toml` 的 pytest 設定沒有排除 `lab` marker（`addopts = "-ra"`），所以一般驗證命令一律用 `uv run pytest -m "not lab"`。`@pytest.mark.lab` 的測試只在使用者明確要求時手動執行，`/verify-milestone` 不執行 | 實驗室測試會連到實際設備 |
| git push | 共用設定只禁止危險推送：推到 main、force（含 `--force-with-lease`、`+refspec`）、刪除遠端分支；不加 push 的 ask。Claude Code 的規則優先順序為 deny > ask > allow，共用設定的 ask 會蓋過個人設定的 allow | 使用者確認：保留個人設定對 `feat/*` 的自動允許 |
| 機密 | Read 與 Edit 都禁止：`.env`、`deploy/.env`、`deploy/secrets/**`、`lab/inventory.yaml`、`lab/idp/.env`、`**/.env`、`**/*.key`、`**/*.p12`、`**/*.pfx`。另以 Bash 規則擋明確點名這些路徑的指令。也禁止 `git add -f`、`git commit --no-verify`（跳過 gitleaks）、`gh pr merge`、`gh repo delete`、`gh secret` | 共用設定的 deny 也會蓋過個人設定對 `head` / `tail` 的自動允許（只限明確點名機密路徑的指令） |
| 搜尋 | 共用設定把 Bash 的 `grep`、`rg`、`git grep` 設為 ask：每次搜尋都要使用者確認，且不設搜尋指令的 allow。依 deny > ask > allow 的優先順序，這條 ask 會蓋過個人設定的 `grep` allow。搜尋要指定明確目錄（`backend/`、`frontend/`、`docs/`），不從 repo 根目錄遞迴、不用 `--hidden` / `--no-ignore`、不搜尋 `lab/`、`deploy/secrets/`、`.env`（`.claude/rules/security.md`） | 專案負責人確認：VS Code Remote 環境沒有 Claude Code 內建的 Grep 工具，全面禁止 Bash `grep` 會讓 Claude 無法搜尋程式碼，所以原本的 `grep` deny 改為 ask |
| 進度紀錄 | 新增 `docs/status.md`，作為唯一持續更新的 Repository 進度表；D8 的表格改標為 2026-12-02 基準快照 | 使用者確認：D8 是決策紀錄，不應隨每個 Milestone 改動；同時避免兩份表並存 |

### 已知限制

- Bash 的 permission pattern 只比對指令字串，不是完整的安全邊界：擋不住變數、萬用字元（如 `cat deploy/*`）與其他讀檔方式。主要防線仍是檔案工具的 Read / Edit deny，以及未允許的指令一律詢問。建議各自在個人設定中收窄 `head`、`tail` 這類讀檔指令的自動允許。
- 本環境沒有內建的 Grep 工具。搜尋的 ask 是人工確認，不是作業系統層級的隔離：使用者確認後，`grep -r` 一樣讀得到 `.env` 等檔案，所以確認時要檢查搜尋範圍。
- Linux Sandbox（讓 Bash 指令也受檔案讀取限制）列為後續評估項目，本次不啟用。
- 驗證命令的 allow 是完整字串比對：寫法稍有不同（例如 `-m 'not lab'` 用單引號）時不會自動允許，會改為詢問。
- 推送 main 的 deny 只看指令字串；在 main 分支上執行不帶參數的 `git push` 擋不住。GitHub Free 的私有 repo 分支保護不生效，仍要靠不在 main 上工作的習慣。

### 尚未同步

- `pages.spec.ts` 的按鈕檢查、README 的按鈕說明與現有畫面仍照「介面修正（2026-11-29）」的全站外框規則（D5「另案修改」）。CLAUDE.md 與 `.claude/rules/frontend.md` 已註明過渡狀態。

> 2026-12-03：本章「Skills」列的「`/finish-milestone` 只整理」與「git push」列的「不加 push 的 ask」，已由下一章「Git 角色（M2-Q16）」取代；其餘各列不變。

## Git 角色（M2-Q16，2026-12-03）

範圍：Claude Code 在 repo 中可以執行哪些 Git 寫入、由誰在什麼時點同意。專案負責人於 2026-12-03 決定（M2 開發前評估的 M2-Q16 選項 3；push／PR 的 ask 為同日另一項決定）。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| WP／Milestone 的 Git 寫入 | 開分支、`git add`（明確路徑）、commit、push `feat/*`、`gh pr create` 可由 Claude Code 執行，但每一步都要先在對話中取得專案負責人明確同意，只做該次同意的範圍 | 專案負責人決定（選項 3）：減少手動步驟，同時保留每一步的確認點 |
| 確認時點 | 分支名稱與 PR 範圍：WP 授權（AUTH-WP-n）或 `/start-milestone` 計畫核准時；commit：收尾時確認分組（每組明確檔案清單）與訊息；push 與開 PR：commit 後**另外**確認 | 一次同意不涵蓋後面的步驟。push 與開 PR 會把內容送到 GitHub，收不回來，所以單獨確認 |
| 合併 | 一律由專案負責人在 GitHub 操作 | 沿用；`gh pr merge` 在共用設定中 deny |
| 非 WP 的 repo 修改 | 規範同步、文件同步、M1 修正等：Claude 只準備修改內容、patch 與指令，Git 寫入由專案負責人執行，直到專案負責人另外指示 | 選項 3 的範圍是 WP；非 WP 是否適用尚未確認，先依較嚴格的做法 |
| 禁止 | `git add .`／`-A`／`--all`／`-f`、推 main、強制推送、刪除遠端分支、rebase 已推送的分支、`--no-verify` | 沿用 `.claude/rules/security.md`、`git-workflow.md` 與 Phase 2C 的 deny |
| push／PR 的 ask | 共用 `.claude/settings.json` 把 `git push`、`gh pr create` 設為 ask；`git commit` 不設 | 專案負責人決定（2026-12-03）：依 deny > ask > allow，會蓋過個人設定對 `feat/*` 的自動允許，成為對話同意之外的第二道防線。commit 只在本機、可以撤回，所以不設 |

### 已知限制

- ask 與 deny 只比對指令字串，`git -C <dir> push` 這類寫法比對不到；主要控制仍是對話中的同意。
- 個人 `settings.local.json` 中與本決定衝突的自動允許，由各自調整。

### 待確認

- 非 WP 的 repo 修改是否也適用選項 3。
- 外部整理文件 04 §4.2、§5.2 與開發指引 v2 的 Git 流程何時同步改寫；在那之前以本章為準。

## M1 修正：驗證錯誤回應（2026-12-03）

範圍：M1 既有功能的資安缺陷（M2 開發前評估 RSK-01）。依 M2-Q19（2026-12-03，選項 C：M1 既有缺陷在 M2 前另開 M1 修正 PR）處理；依 D1，這是 M1 底下的修正 PR，不是新的 Milestone。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 問題 | FastAPI 0.165.0 + pydantic 2.14.4 預設的 422 回應，每筆錯誤帶 `input`（欄位缺漏時是整個請求 body）與 `ctx`。登入、改密碼、重設密碼、建立使用者、IdP `client_secret` 的請求驗證失敗時，回應會帶回明文密碼或機密 | 2026-12-03 在 crx-dev（容器內版本同上）與 main a6710cf 實測重現；api、nginx log 沒有記到 |
| 處理 | `app/api/errors.py` 全域處理 `RequestValidationError`：狀態碼仍是 422，`detail` 仍是陣列，每筆錯誤只保留 `type`、`loc`、`msg`（白名單） | 一次涵蓋所有端點，日後新增含機密欄位的端點（如 M2 私鑰、PFX 密碼上傳）不需逐一處理。用白名單而非只刪 `input`：`ctx` 可能帶驗證器的例外物件，pydantic 日後新增的鍵也不會自動外洩 |
| 相容性 | 前端 `api/client.ts` 只判斷 `detail` 是陣列 → `validation_error`，不讀 `input`、`ctx`，不需修改 | — |
| `loc` | 保留。少數情況下欄位名稱由用戶端提供（偏好設定的鍵名、`extra="forbid"` 擋下的未知欄位名），回傳的是鍵名，不是值 | 欄位位置是用戶端修正請求所需的資訊 |
| 稽核 | 驗證失敗（422）維持不寫 audit_log（現況），本次不改 | 是否稽核屬稽核規則，需另外決定 |
| 測試 | `tests/test_validation_errors.py`：sanitizer 單元測試；登入、TOTP 登入、JSON 格式錯誤（不需資料庫）；改密碼、重設密碼、建立使用者、IdP `client_secret`（需資料庫）。全部只用假值 | — |

## M1 增補：閒置自動登出（2026-12-11）

範圍：專案負責人 2026-12-10 提出的新需求（登入後閒置逾時，1～480 分鐘）。依 D1，這是 M1 底下的增補，不是新的 Milestone；依 IT-Q09 排在 M4 驗收後、M5 開始前。規格草案在專案檔案 `session-idle/Session-Idle-Timeout-Spec-Draft-2026-12-10.md`。時間為台北時間。

### 決定

| 編號 | 議題 | 決定 | 時間 |
| --- | --- | --- | --- |
| — | 放置位置 | 不放密碼規則（密碼規則不套用 SSO 帳號，放那裡 SSO 帳號就沒有閒置限制），放在設定中的 Session 相關項目 | 12-10 14:50 |
| — | 層級 | 平台預設＋客戶（租戶）覆寫；不細到 Site。一個帳號只屬於一個客戶（M1a「role_assignment 雙重保護」），平台帳號不屬於任何客戶，所以不需要「跨客戶取最短」的規則 | 12-10 14:50 |
| IT-Q01 | 適用對象 | 所有帳號（所有角色，本機與 SSO） | 12-10 15:17 |
| IT-Q02 | 客戶覆寫由誰設定 | 系統管理員與該客戶的客戶管理員（`tenant.update`），範圍 1～480，可比平台預設寬鬆 | 12-10 15:17 |
| IT-Q03 | 平台預設 | 維持 30 分鐘，M1a「Session 儲存」的「閒置 30 分鐘」不變，只改為可在畫面設定 | 12-10 15:10 |
| IT-Q04 | `CRX_SESSION_IDLE_MINUTES` | 移除，只由系統設定管理；仍設定時 api 啟動記一行警告（不記值） | 12-10 15:17 |
| IT-Q05 | 背景輪詢 | 不算活動：前端輪詢帶 `X-CRX-Background: 1`，後端照常驗證，但不更新 `last_seen_at` | 12-10 15:17 |
| IT-Q06 | 到期前提醒 | 要：到期前 60 秒（限制短於 2 分鐘時為一半時間）提醒，可按「繼續使用」；同一瀏覽器的分頁以 `BroadcastChannel` 共用活動 | 12-10 15:17 |
| IT-Q07 | 稽核 | 偵測到逾時時寫 `session.expired`，每個 Session 一次；不另做排程掃描 | 12-10 15:17 |
| IT-Q08 | 絕對時限 | 本次不動，維持 `CRX_SESSION_ABSOLUTE_HOURS`（12 小時） | 12-10 15:17 |
| IT-Q09 | 排程與 Git | M4 驗收後、M5 前，以 M1 增補處理；非 WP 修改，Claude 準備 patch，專案負責人執行 Git | 12-10 15:17 |

### 實作

| 議題 | 做法 |
| --- | --- |
| 平台預設 | `system_setting` 鍵 `session_idle_minutes`（`SystemSettings` 預設 30）；`PATCH /api/settings` 範圍 1～480，稽核沿用 `settings.update`。每次請求只讀這一個鍵（`platform_session_idle_minutes()`），存的值格式不對或超出範圍時用預設 |
| 客戶覆寫 | `tenant.session_idle_minutes` INTEGER NULL，CHECK 1～480（migration `0019`）。NULL＝沿用平台預設，既有客戶都是 NULL。`PATCH /api/tenants/{id}`：帶 `null` 是改回平台預設，沒帶是不變（與其他 NOT NULL 欄位「null＝不變」不同）；稽核沿用 `tenant.update` |
| 有效值 | `app/auth/sessions.py` 的 `idle_limit()`：客戶帳號用客戶的值，沒有就用平台預設；平台帳號一律用平台預設。每次請求重新計算，所以修改後立即套用到已登入的 Session |
| 逾時處理 | `find_active_session()` 逾時時丟出 `SessionExpiredError`；`deps.py` 把 Session 標記撤銷（`revoked_reason` 為 `idle_timeout` 或 `absolute_timeout`），只有實際撤銷成功的那個請求寫 `session.expired`（`details`：`reason`、`idle_minutes`、`idle_source`），回 401 `session_expired`。之後的請求回 `not_authenticated` |
| 最後活動時間 | `last_seen_at` 的寫入間隔由固定 60 秒改為 `min(60 秒, 閒置時間 ÷ 10)`。原本設成 1 分鐘時，每 30 秒操作一次仍會被登出 |
| `/api/me` | 新增 `session_idle_minutes`（有效值）、`session_idle_source`（`tenant`／`platform`）、`session_idle_platform_minutes`（客戶頁顯示「沿用平台預設（N 分鐘）」用；客戶管理員讀不到系統設定） |
| 前端 | `client.ts`：`background` 選項送 `X-CRX-Background`；非背景且非 401 的回應通知活動；401 處理器收到錯誤代碼，`session_expired` 時登入頁顯示「閒置過久或登入時間已到」。`IdleLogoutWatcher.vue`（App 內、登入時掛上）依 `composables/idleLogout.ts` 的時間計算提醒，到期時以背景請求向伺服器確認，不自行判定登出。推送工作明細、信任庫兩頁的自動重新整理改為背景請求 |
| 畫面 | 系統設定新增「閒置自動登出（分鐘）」；客戶明細與編輯對話框新增「閒置自動登出」，留空＝沿用平台預設。系統設定頁目前沒有分區，欄位放在「每個帳號的信任 IP 上限」之後，沒有另做「登入與 Session」區塊標題（DS v1.3 沒有設定頁分區的規範） |
| 提醒對話框 | 沿用 `useConfirmDialog`，不新增元件或按鈕種類 |

### 測試

- 後端 `tests/test_session_idle.py`：有效值（平台／客戶）、存值格式錯誤時用預設、平台設定範圍與權限與稽核、客戶覆寫的 null 與未帶、客戶管理員只能改自己客戶（範圍外 404、權限不足 403）、CHECK、已登入 Session 立即套用並只稽核一次、平台帳號、絕對時限、SSO 帳號、1 分鐘設定下每 30 秒操作不會被登出、背景請求不延長、寫入間隔、停用環境變數的警告、migration 往返。
- 前端：`composables/idleLogout.spec.ts`（時間計算、分頁訊息）、`api/client.spec.ts`（背景標頭、活動通知、401 代碼）。

## M2 憑證庫：資料表與私鑰加密（WP-1，2026-12-03）

範圍：M2 的第一個工作包（WP-1）。專案負責人於 2026-12-03 授權 M2 實作（AUTH-M2，16:23），並於同日 16:53 核准 WP-1 計畫與欄位提案（AUTH-WP-1；依 M2-Q17：欄位由 Claude Code 提出、專案負責人在 migration 前逐表核准、寫入本文件）。時間為台北時間。

### 前置決策

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| M2-Q04 信封加密 | 沿用 vault v1 格式（見「Vault、資料庫與測試」）。憑證私鑰的 purpose 綁 tenant 與版本：`cert_version.key:<tenant_id>:<version_id>`。全平台一把主金鑰，不做每 tenant KEK；M1 既有密文（TOTP、IdP 機密）不遷移；主金鑰輪替工具另排 | 16:45 |
| M2-Q08 跨 Site | 一張憑證可以屬於多個 Site（關聯表 `certificate_site`） | 16:46 |
| M2-Q08 C-1 | 憑證可以不屬於任何 Site，表示整個客戶共用。Site 使用者對這類憑證與共用憑證的權限，併入 M2-Q02（WP-3 前） | 16:47 |
| M2-Q11 目前版本與去重 | 目前版本一律由使用者手動指定（第一個版本自動成為目前版本；切換 API 與稽核在 WP-3、畫面在 WP-7）；指紋去重的範圍是同一張憑證的所有版本 | 16:47 |
| M2-Q17 程序 | 欄位核准與 AUTH-WP-1 同時；之後的 WP 新增或修改這些表的欄位，走同一套程序（提案 → 逐表核准 → 寫入本文件），不得在實作中順便加 | 16:23 |
| `csr_request` | 移到 WP-6：它的關聯欄位與狀態值屬 M2-Q12（WP-6 前），尚未決定 | 16:53 |

### 與原始設計的差異

設計 v5 §資料模型的 `certificate` 只有一個 site。依 M2-Q08 改為 `certificate_site` 關聯表（0～多個 Site），並在 `certificate`、`cert_version` 直接記 `tenant_id`。設計文件 §資料模型與外部整理文件 01 §4.1 待下次改版時更新；在那之前以本章為準（D4 ②）。

### 資料表（migration `0005`，`app/models/certificate.py`）

**`certificate`**（邏輯上的一張憑證）

| 欄位 | 型別 | 說明 |
| --- | --- | --- |
| `id` | uuid | uuidv7；另有 `UNIQUE (id, tenant_id)` 供複合外鍵 |
| `tenant_id` | uuid | FK `tenant`，ON DELETE RESTRICT（客戶底下有憑證時不能直接刪客戶） |
| `name` | varchar(200) | `UNIQUE (tenant_id, name)` |
| `tags` | jsonb | 字串陣列，預設 `[]` |
| `expiry_notify_days` | integer，可空 | `> 0`；空值＝沿用客戶或 Site 的門檻（門檻本身見 Q-27） |
| `current_version_id` | uuid，可空 | 複合 FK `(current_version_id, id)` → `cert_version (id, certificate_id)`，DEFERRABLE INITIALLY DEFERRED：目前版本一定屬於這張憑證；可空只為了同一交易內先建憑證再建版本 |
| `created_at`、`updated_at` | timestamptz | — |

**`certificate_site`**（憑證與 Site 的關聯）

| 欄位 | 型別 | 說明 |
| --- | --- | --- |
| `certificate_id`、`site_id` | uuid | 主鍵 |
| `tenant_id` | uuid | 複合 FK `(certificate_id, tenant_id)` → `certificate` 與 `(site_id, tenant_id)` → `site`，都是 ON DELETE CASCADE：資料庫保證憑證和 Site 屬於同一客戶；刪除 Site 只解除關聯 |
| `created_at` | timestamptz | — |

**`cert_version`**（每個版本，只增不改，由程式保證）

| 欄位 | 型別 | 說明 |
| --- | --- | --- |
| `id` | uuid | uuidv7；另有 `UNIQUE (id, certificate_id)` |
| `tenant_id`、`certificate_id` | uuid | 複合 FK → `certificate (id, tenant_id)`，ON DELETE RESTRICT |
| `version_no` | integer | `>= 1`；`UNIQUE (certificate_id, version_no)` |
| `leaf_der` | bytea | 葉憑證 DER；PEM 在下載時產生 |
| `chain_der` | bytea[] | 中繼憑證，葉憑證往上排序（排序方式依 M2-Q06a） |
| `private_key_enc` | bytea，可空 | `app/vault/cert_keys.py` 的 blob；可空是因為 M2-Q10 尚未決定 |
| `fingerprint_sha256` | char(64) | 小寫十六進位；`UNIQUE (certificate_id, fingerprint_sha256)`（M2-Q11） |
| `subject_dn`、`issuer_dn` | text | `issuer_dn` 有索引 |
| `serial_number` | varchar(64) | 小寫十六進位，無分隔符號 |
| `not_before`、`not_after` | timestamptz | `not_after` 有索引 |
| `san` | jsonb | `[{"type": "dns" \| "ip" \| …, "value": …}]` |
| `source` | varchar(32) | `upload`、`self_signed`、`csr` |
| `key_reused` | boolean | 預設 false |
| `created_at` | timestamptz | — |

不另存金鑰類型、長度、簽章演算法、中繼憑證指紋（都可由 DER 算出）；匯入者與來源格式記在稽核。日後需要時依 M2-Q17 程序另提。

> 2026-12-04：`private_key_enc` 已由 migration `0006` 改為必填（M2-Q10 (a)，隨 AUTH-WP-2 核准），見下方「M2 WP-2：解析、政策檢查與鏈建構」。`chain_der` 的排序方式已依 M2-Q06a 定案，見同一章。

### 私鑰加密介面（`app/vault/cert_keys.py`）

| 函式 | 用途 |
| --- | --- |
| `seal_cert_key` | 加密私鑰（PKCS#8 DER） |
| `rewrap_cert_key` | 把上一版或 CSR 的私鑰重新加密成另一個版本自己的密文（`key_reused`、CSR 配對）；明文只在 vault 模組內 |
| `open_cert_key` | 取出明文，必須聲明 `KeyUse`（只有 `download`、`push`）。`tests/test_cert_keys.py` 檢查呼叫的模組；新增呼叫端（WP-4 下載、M4 推送）要改該測試的清單，供人工審閱 |

## M2 WP-2：解析、政策檢查與鏈建構（2026-12-04）

範圍：M2 的第二個工作包。專案負責人於 2026-12-04 01:04 核准 WP-2 計畫（AUTH-WP-2，含第 2 節鏈建構細則、第 3 節設定範圍、設定畫面放 WP-7）。WP-2 只有純函式（`app/certs/`），不寫資料庫、不提供匯入 API（WP-3）、不連網路（AIA 是 WP-5）。時間為台北時間。

### 前置決策

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| M2-Q09 拒絕或警告 | 拒絕：無法解析、沒有或有兩張以上葉憑證、私鑰不成對、已過期、SHA-1／MD5 簽章、RSA < 2048、不支援的金鑰類型。警告：葉憑證沒有 SAN、中繼缺漏、尚未生效、即將到期。有效期套用到葉與中繼（根只警告）；金鑰長度與類型套用到全部；簽章演算法不檢查自簽根憑證。支援 RSA ≥ 2048、ECDSA P-256／P-384／P-521 | 2026-12-03 22:39 |
| M2-Q10 (a) | 新憑證一定要有私鑰；更新版本時私鑰留空沿用上一版（`key_reused`），所以每個版本都有私鑰。migration `0006` 把 `cert_version.private_key_enc` 改為 NOT NULL | 2026-12-03 22:40 |
| M2-Q10 (b) | 一次上傳的所有檔案組成一張憑證（不是批次匯入） | 2026-12-03 22:40 |
| M2-Q10 (c) | 加密私鑰檔（加密 PKCS#8、舊式加密 PEM）比照 PFX：要求密碼；密碼不儲存、不寫稽核、不出現在錯誤訊息 | 2026-12-03 22:40 |
| M2-Q23 上限 | 建議值，但設成系統設定（不是程式常數）；RSA 下限 2048 是規格，不做成設定 | 2026-12-03 22:40 |
| M2-Q06a 簽發關係 | B：名稱與金鑰識別碼找候選，再逐層驗證簽章（情況 B） | 2026-12-03 22:41 |
| M2-Q06d | 納入 M2：只驗證平台手上憑證之間每一層的簽章；不做信任評估、不查廢止（M2-Q06b、M3）。驗收可以主張「每一層簽章正確」，不能主張「鏈可信」 | 2026-12-03 22:41 |

### 匯入上限（系統設定，`/api/settings`）

沿用既有的設定 API 與稽核 `settings.update`（只有系統管理員可改）。合法範圍的原則：可以調嚴，調鬆有上限，避免失去防護。管理畫面的輸入欄位在 WP-7；在那之前用預設值，可用 API 修改。

| 設定鍵 | 預設 | 合法範圍 | 上限的理由 |
| --- | --- | --- | --- |
| `cert_import_max_bytes` | 1,048,576 | 65,536～1,048,576 | 超過 1 MB，Starlette 會把上傳內容（含私鑰）寫進磁碟暫存檔 |
| `cert_import_max_files` | 10 | 1～50 | — |
| `cert_import_max_certs` | 16 | 2～64 | 同時是鏈建構的長度上限 |
| `cert_rsa_max_bits` | 8192 | 4096～16384 | 驗證 RSA 私鑰的時間在本機實測：4096 位元約 0.3 秒、8192 位元約 4.4 秒，位元數加倍約增為十倍以上 |
| `cert_pbkdf2_max_iterations` | 1,000,000 | 10,000～10,000,000 | 也套用到 PKCS#12 的 KDF、PBES1 與 PKCS#12 MAC 的迭代次數 |
| `cert_scrypt_max_n_log2` | 20 | 14～20 | 2^20 搭配 r=8 約用 1 GB 記憶體 |
| `cert_scrypt_max_r` | 8 | 1～16 | — |
| `cert_scrypt_max_p` | 1 | 1～4 | — |
| `cert_password_max_length` | 1024 | 64～4096 | 以字元計 |

### 解析（`app/certs/parse.py`、`app/certs/kdf.py`）

| 項目 | 規則 |
| --- | --- |
| 格式 | PEM（可多段，分檔或合一；區塊外的文字忽略）、DER、P7B（PEM／DER）、PKCS#12、私鑰（PKCS#8、PKCS#1、SEC1；加密 PKCS#8 與舊式加密 PEM 需要密碼）。其他 PEM 區塊（例如 CSR）拒絕並列出區塊名稱 |
| 私鑰 | 一次匯入最多一把（同一把重複出現視為一把）；兩把以上不同的私鑰拒絕。統一轉成未加密的 PKCS#8 DER 交給 `app/vault/cert_keys.py`；呼叫端不留其他副本 |
| 重複憑證 | 指紋相同的憑證合併為一張（資訊），仍計入張數上限 |
| KDF 參數 | 解開 PKCS#12 或加密 PKCS#8 **之前**，先用 cryptography 內建的 `cryptography.hazmat.asn1` 讀出參數（PBKDF2／PKCS#12 PBE／PBES1 的迭代次數、scrypt 的 N、r、p、PKCS#12 MAC 與 PBMAC1 的迭代次數），超過上限就拒絕。不認得的加密或 KDF 演算法一律拒絕。沒有新增套件 |
| RSA 長度 | 私鑰先以不驗證的方式載入、檢查長度上限，通過後才重新載入並驗證；憑證內的 RSA 公鑰也在解析時檢查上限 |
| 錯誤 | `CertImportError` 只帶固定代碼（`app/certs/errors.py`）與數值、檔案序號、PEM 區塊名稱；不串接底層例外（`from None`），訊息與 repr 不含輸入內容、私鑰或密碼 |

### 政策檢查（`app/certs/policy.py`）

| 檢查 | 葉憑證 | 中繼 | 根（自簽） |
| --- | --- | --- | --- |
| 已過期 | 拒絕 | 拒絕 | 警告 |
| 尚未生效、即將到期 | 警告 | 警告 | 警告 |
| 金鑰類型與長度 | 拒絕 | 拒絕 | 拒絕 |
| SHA-1／MD5 簽章 | 拒絕 | 拒絕 | 不檢查 |
| 沒有 SAN | 警告 | — | — |

- 葉憑證：不是 CA（Basic Constraints）的那一張。沒有 Basic Constraints、但簽發了另一張已提供憑證的舊式 CA，不算葉憑證。
- 即將到期的門檻由呼叫端傳入（客戶設定，Q-27）。
- 私鑰：新憑證沒有私鑰時拒絕；更新版本時由 WP-3 改傳「不要求」，沿用上一版。

### 鏈建構（`app/certs/chain.py`，AUTH-WP-2 第 2 節）

1. 從葉憑證開始，每一層在尚未使用的已提供憑證中找候選：Subject DN 等於子憑證的 Issuer DN；兩邊都有 AKI／SKI 時也必須相等。
2. 候選必須通過 `verify_directly_issued_by` 才接上。名稱符合但簽章不符的，列為「簽章不符」警告，不接進鏈。
3. 兩張以上候選都通過（交互憑證）：全部標示，暫時選「之後還能再往上接」的那張，平手時選到期日最晚的。正式規則屬 M2-Q06c（WP-5）。（2026-12-04：WP-5 改用 C1 規則，見「M2 WP-5：鏈補齊」。）
4. 接到自簽憑證（根）就停止；根不放進 `chain_der`，結果中列為資訊。
5. 沒用到的憑證列為「不屬於此鏈」警告，不儲存。
6. 鏈的長度不超過憑證張數上限。
7. 沒接到根：列為「中繼缺漏」警告。

`chain_der` 的順序：葉憑證的簽發者在前，往上排列，不含葉與根。

### 實作時的判讀（AUTH-WP-2 未逐項列出，請審閱）

| 項目 | 做法 | 理由 |
| --- | --- | --- |
| 無法驗證的簽章 | cryptography 不驗證 SHA-1／MD5 簽章。自簽根的簽章本來就不評估（M2-Q09 第 4 節），所以這種根仍算根。其他層只有在唯一候選時才接上，並記在 `Chain.unverified`；這種匯入一定被拒絕（政策檢查拒絕弱簽章，`assess()` 另外保證） | 讓結果顯示真正的問題（弱簽章），而不是誤報「中繼缺漏」 |
| 不認得的簽章演算法 | 拒絕（`unsupported_signature_algorithm`） | 無法判斷強度，比照 M2-Q09 #1「格式不支援」 |
| PKCS#12 只接受 DER | KDF 參數用 DER 讀取；BER 編碼（不定長度）的檔案拒絕 | 讀不到參數就無法事先限制 KDF，寧可拒絕。**2026-12-06 改為接受 BER**，見下方「PKCS#12 的 BER 編碼」 |
| 不需要密碼的 PFX 卻給了密碼 | 視為密碼錯誤 | cryptography 無法分辨；不另外重試 |

### 已知限制

- PKCS#12 **加密區塊內**的私鑰：它自己的 KDF 參數與 RSA 長度要解開外層之後才看得到，無法事先檢查（外層加密的參數有檢查）。cryptography 解析 PKCS#12 時也會直接驗證私鑰，長度超過上限的 RSA 私鑰會先花時間驗證才被拒絕。OpenSSL 的預設做法（以及測試用的 cryptography 匯出檔）把私鑰放在未加密區塊，參數看得到；Windows、Java 的匯出檔尚未實測；刻意構造的檔案仍可能讓單次匯入耗用較多 CPU。WP-3 計畫要提出對策（例如在 worker 的獨立程序中解析並設 CPU 時間上限）。（2026-12-04：WP-3 改在 api 容器內的獨立子程序解析，見下一章「解析隔離」。）
- Windows 匯出的 PFX 是否有 BER 編碼，尚未用實際檔案驗證。（2026-12-06：已由實際檔案證實，並改為接受，見下方「PKCS#12 的 BER 編碼」。）
- 「沒接到根」一律警告「中繼缺漏」：只上傳葉與中繼（不含根，這是常見做法）時也會出現。離線無法判斷最上層的簽發者是根還是另一張中繼；建議 WP-5（AIA）時再區分。（2026-12-04：匯入時仍照此警告；WP-5 的補齊結果以 `root_reached` 區分。）

### PKCS#12 的 BER 編碼（2026-12-06）

M2 驗證時，專案負責人用實際的 PFX 匯入被拒絕（`unparseable`）：外層與內層都是 BER 不定長度編碼，加密是舊式 RC2-40／3DES、MAC SHA-1。專案負責人 2026-12-06 11:10 決定接受 BER（小修正）。

| 項目 | 做法 |
| --- | --- |
| 外層 | `app.certs.kdf.pkcs12_der` 把整個 PFX 重新編成 DER：不定長度改為定長、分段的 OCTET STRING 合併、SET 排序。**檢查 KDF 參數的與交給 cryptography 解密的是同一份 DER**。DER 檔案轉換後完全相同，行為不變 |
| 內層 | AuthenticatedSafe 與 SafeContents 放在 OCTET STRING 裡，受 MAC 保護，所以不改動，原樣交給 cryptography；只另外轉一份 DER 來讀 KDF 參數 |
| 轉換器範圍 | 只處理 PKCS#12 用得到的：低標籤號、長度最多 4 bytes、建構型只接受 SEQUENCE、SET、OCTET STRING，最多 32 層；其他一律拒絕（`unparseable`） |
| 安全 | KDF 上限、密碼、私鑰處理都不變。內層由兩個解析器各讀一次（本模組讀參數、OpenSSL 解密），理論上可能讀出不同結果；最壞情況由解析子程序的 CPU 時間上限擋下（「解析隔離」） |

已知限制：內層加密內容若以建構型 `[0]` 分段（BER 允許），仍會被拒絕，目前沒有遇到這種檔案。cryptography 對整個檔案不是 DER 的 PKCS#12 會先警告再改用 BER 解析，並表示將來可能改成錯誤；外層已轉成 DER，實測沒有這個警告。

## M2 WP-3：匯入 API 與版本（2026-12-04）

範圍：M2 的第三個工作包。專案負責人於 2026-12-04 08:52 核准 WP-3 計畫（AUTH-WP-3，「全部核准」，含 API、解析隔離、部署開關與 nginx 做法、稽核寫法、權限矩陣與 G-04、分支與 commit 拆分）。時間為台北時間。

### 前置決策

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| M2-Q25 匯入與鏈建構 | 離線鏈建構（WP-2 `assess()`）是匯入的必要步驟，跑完且沒有拒絕項才存；鏈沒接到根以「中繼缺漏」警告存入。AIA 補齊（WP-5）不是匯入的條件。WP-3 驗收：存入的 `chain_der` 等於離線鏈建構的結果，警告列在回應與稽核。補齊後改寫既有版本或另存新版本，由 WP-5 決定 | 08:40 |
| M2-Q02 權限 | 矩陣等於 `rbac.py` 現有對照：`cert.read` 除稽核員外都有；`cert.write`、`cert.key_download` 只有系統、客戶、Site 管理員；操作員有 `cert.read`、`push.execute`。不新增權限碼 | 08:44（矩陣隨 AUTH-WP-3 08:52 確認） |
| M2-Q08 C-1 Site 規則 | A：Site 範圍的角色讀得到「至少一個 Site 在自己範圍內」的憑證與客戶共用憑證（0 個 Site）；修改、匯入新版本、含私鑰下載只限「每一個 Site 都在自己範圍內」的憑證；共用憑證只有整個客戶範圍的角色能改，Site 管理員也不能建立；修改 Site 關聯時前後都要在範圍內 | 08:44 |
| G-04 API token | M2 期間沒有 API token，憑證 API 只接受登入 session（含 CSRF）。日後加入 API token 時，必須重新檢查它能否呼叫含私鑰下載（避免繞過 TOTP 重新驗證） | 隨 AUTH-WP-3 08:52 |
| Q-33 稽核 | `audit_log` 沿用現有欄位（已有客戶、Site、結果、追蹤編號），不改資料表；設計 v5 §資料模型的 `audit_log` 列待改版時對齊。**跨 Site 憑證每個 Site 各寫一筆**（不採建議的「Site 留空」）。作業 Log 不在 M2（M4 決定） | 08:47 |
| M2-Q13「啟用」 | E1：在正式部署對實際使用者開放才算啟用；開發環境、CI、實驗室只用測試資料，不算。加部署開關，預設關閉 | 08:48 |
| M2-Q13b 模式 A | A1：支援私鑰上傳。nginx／api 暫存檔與 core dump 的處置完成並實測後，由專案負責人再確認一次，模式 A 才算通過 Gate | 08:48 |
| M2-Q13a 模式 B／C | B1：M2 期間維持未啟用（Cloudflare 代理會在邊緣解開 TLS；要啟用須先做架構決定，最遲 M4 部署前評估） | 08:48 |

### API（`app/api/routes/certificates.py`）

| 方法與路徑 | 權限 | 說明 |
| --- | --- | --- |
| `GET /api/certificates` | `cert.read` | 清單（篩選 `tenant_id`、`site_id`、`q`、`tag`、`expires_before`；`limit`／`offset`；回 `items`、`total`） |
| `GET /api/certificates/{id}`、`/{id}/versions` | `cert.read` | 明細與版本；不含私鑰 |
| `GET /api/certificates/import-options` | `cert.write` | 私鑰上傳是否啟用與匯入上限（給 WP-7） |
| `POST /api/certificates` | `cert.write` | 新憑證；第一個版本自動成為目前版本 |
| `POST /api/certificates/{id}/versions` | `cert.write` | 新版本；不會自動成為目前版本（M2-Q11） |
| `PUT /api/certificates/{id}/current-version` | `cert.write` | 切換目前版本 |
| `PATCH /api/certificates/{id}` | `cert.write` | 名稱、標籤、到期通知天數、Site 關聯 |

- 上傳是 JSON，檔案內容以 base64 放在 `files[].data`，不收檔名；密碼是 `SecretStr`，只用來解密。
- 拒絕回 422 `{code: "certificate_rejected", findings}`，`findings` 只有 WP-2 的固定代碼、嚴重度、指紋與數值。其他錯誤代碼：`tenant_required`、`unknown_site`、`certificate_name_taken`、`duplicate_version`、`private_key_upload_disabled`（403）、`import_busy`（503）、`request_too_large`（413）。
- 系統管理員匯入必須指定客戶；其他角色只在一個客戶有 `cert.write` 時可省略。
- 範圍外回 404；看得到但不能改回 403（`app/certs/scope.py`）。

### 版本與私鑰

| 項目 | 規則 |
| --- | --- |
| 沿用私鑰 | 新版本沒附私鑰時，在同一張憑證的版本中由新到舊找「葉憑證公鑰與新葉憑證相同」的版本，以 `rewrap_cert_key` 重新加密成新版本自己的密文（比對公鑰不需解開私鑰）。找不到時拒絕（`private_key_missing`）。`key_reused` 為 true |
| 去重 | 指紋與同一張憑證的既有版本相同時拒絕（409 `duplicate_version`）。同一張憑證可以在同一客戶下建成不同名稱的兩張憑證（M2-Q11 的去重範圍只在同一張憑證內） |
| 版本 id | 先向資料庫取 `uuidv7()`，私鑰以該版本的 purpose 加密後再寫入 |
| 未檢查 | 新版本不檢查主體或 SAN 是否與舊版本一致（換發時可能改變） |
| 到期門檻 | 憑證的 `expiry_notify_days`，沒有時用客戶的 `expiry_threshold_days`（Site 層級待 Q-27） |

### 解析隔離（`app/certs/isolation.py`）

- 每次匯入在 api 容器內開一個子程序（`multiprocessing` 的 `forkserver`）執行 WP-2 的 `parse_import` 與 `assess`。子程序設 CPU 時間（`RLIMIT_CPU`）、記憶體（`RLIMIT_AS`）上限並關閉 core dump；另有牆鐘逾時（CPU 秒數 ×2＋10 秒）。超過上限回拒絕 `parse_resource_limit`。
- 不交給 worker：工作內容要經過 Valkey，私鑰與密碼會出現在佇列裡。
- 子程序經程序間管道交回葉憑證、鏈、警告與未加密的 PKCS#8 DER（只在匯入被接受時），api 立即交給 vault 加密。子程序的未預期錯誤只記錄例外類型，不記訊息。
- 同時解析數到上限時回 503 `import_busy`。部署設定見 README（`CRX_CERT_PARSE_*`）。

### 傳輸路徑（M2-Q13）

| 項目 | 做法 |
| --- | --- |
| 部署開關 | `CRX_CERT_KEY_UPLOAD_ENABLED`，程式、Compose、`.env.example` 預設都是 `false`。關閉時新憑證匯入回 403 `private_key_upload_disabled`；新版本的上傳內容含私鑰時同樣拒絕，只沿用私鑰的新版本可以匯入。都寫稽核 |
| nginx | `location /api/certificates`（前綴）：`client_max_body_size 2m`、`client_body_buffer_size 2m`，請求整個留在記憶體 |
| api | 收 JSON（不用 multipart，Starlette 不會寫暫存檔）；`/api/certificates` 的 POST 在讀取 body 前先依 `Content-Length` 拒絕超過 2 MB 的請求（413） |
| core dump | Compose 的 api 加 `ulimits: core: 0`；解析子程序也設為 0 |
| 實測（2026-12-04，雲端工作環境） | 以 repo 的 nginx 設定（nginx 1.30.8）對測試 upstream 送約 1.3 MB 的 JSON：`/api/certificates` 與 `/api/certificates/{id}/versions` 在 HTTP/2、HTTP/1.1 都**沒有**產生 `client_body_temp` 檔案；對照組 `/api/users` 兩種協定都寫了暫存檔；超過 2 MB 回 413 |
| 實測（2026-12-04 17:03，crx-dev，PR #20 合併後） | 匯入 201（警告 `missing_intermediate`）；約 1.2 MB 的匯入請求 422 `unparseable`；`/api/certificates` 的 nginx 暫存檔紀錄 0 → 0，對照組 `/api/users` 1 → 2；`client_temp` 沒有檔案；api 的 core dump 上限 0 |
| **M2-Q13b Gate（模式 A）** | **通過**：專案負責人依上列實測確認（2026-12-04 17:12）。模式 A 的正式部署可打開 `CRX_CERT_KEY_UPLOAD_ENABLED`；模式 B／C 仍未啟用；含私鑰下載另依 M2-Q13c（見「M2 WP-4」） |

### 稽核（Q-33 B）

| 項目 | 做法 |
| --- | --- |
| 動作 | `certificate.create`、`certificate.version_create`、`certificate.current_version_set`、`certificate.update` |
| 每個 Site 一筆 | `Auditor.action()` 的 `ActionRecord.site_ids`：N 個 Site 寫 N 筆，各填一個 `site_id`；0 個 Site 寫一筆、`site_id` 留空。同一動作的多筆共用 `trace_id`，`details.site_ids` 列出全部。成功與失敗都一樣 |
| 失敗時的 Site | 新憑證：請求的 Site 經確認屬於該客戶後才採用，之前的失敗只寫一筆；其他動作：憑證既有的 Site |
| 修改 Site 關聯 | 修改前後 Site 的聯集各寫一筆 |
| `details` | `name`、`formats`（來源格式：`pem`、`der`、`p7b`、`pkcs12`、`key`（私鑰檔）、`encrypted_key`（加密私鑰檔））、`findings`（警告與拒絕代碼）、`version_no`、`fingerprint`、`reused_from_version`、`site_ids`；修改記 `changes`，切換記 `from_version`／`to_version`。不記檔名、檔案內容、密碼、私鑰 |
| 鍵名 | 是否沿用私鑰記為 `reused_from_version`（版本號），不用 `key_reused`：稽核依鍵名遮蔽，含 `key` 的鍵會變成 `***`（M1d） |

### 已知限制

- 解析時資料庫交易保持開啟（權限檢查在解析前），單次最長約為 CPU 上限的兩倍；同時解析數受 `CRX_CERT_PARSE_WORKERS` 限制。
- 子程序的記憶體上限是位址空間（`RLIMIT_AS`），比實際使用量寬鬆；設太低會讓正常匯入失敗。
- 同一張憑證同時匯入兩個新版本時，以資料列鎖排隊；仍衝突時回 409。

## M2 WP-4：下載（2026-12-04）

範圍：M2 的第四個工作包。專案負責人於 2026-12-04 17:23 核准 WP-4 計畫（AUTH-WP-4，「全部核准」，含 `user_session.password_reauth_at` 欄位、沒有 TOTP 的外部帳號先綁 TOTP、密碼重新驗證失敗達門檻時鎖定並撤銷 session、任何版本都能下載、分支名稱）。時間為台北時間。

### 前置決策

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| M2-Q03 重新驗證 | **C**（不是 Claude 的建議 A）：有 TOTP 的帳號以 TOTP 重新驗證；**沒有 TOTP 的本機帳號改以登入密碼重新驗證**；沒有 TOTP 的外部（SSO）帳號沒有本機密碼，要先綁定 TOTP。比設計 v5 A4「重新驗證 TOTP」寬鬆，是專案負責人核准的偏離，只適用於下載私鑰 | 17:18 |
| G-05 重新驗證與 session | 重新驗證綁在 session 上：另一個 session 要自己驗證，登出或撤銷即失效 | 隨 M2-Q03 |
| M2-Q20 R1 重試 | 沿用 M1「敏感動作重新驗證」：同一個 session 5 分鐘內（`reauth_max_age_minutes`）可重試或換格式，每次下載都要填理由、各寫一筆稽核。各情境見下方「稽核」 | 17:18 |
| M2-Q20 公開格式 | cert、chain、fullchain、DER 也寫一筆成功稽核（設計 v5 A4「一般紀錄」；不要求理由與重新驗證） | 17:18 |
| M2-Q21 格式 | PFX 密碼由使用者下載時輸入，12～128 字，不檢查字元種類，不儲存、不寫稽核；預設 AES-256（PBES2／PBKDF2-HMAC-SHA256／AES-256-CBC，MAC SHA-256），可選 3DES（pbeWithSHA1And3-KeyTripleDES-CBC，MAC SHA-1）；PFX 含葉、私鑰與中繼（不含根）；私鑰 PEM 只提供 PKCS#8（PKCS#1／SEC1 待 M4～M6 有設備需要再加）；合併檔順序葉 → 中繼 → 私鑰 | 17:19 |
| M2-Q13c 範圍 | Gate 涵蓋 key、合併檔、PFX、PFX 下載密碼四項，各自評估，不沿用上傳的評估 | 17:19 |
| M2-Q13c 模式 A | A1：支援。WP-4 合併並在 crx-dev 實測後，專案負責人再確認一次才算通過；之前一律**未啟用** | 17:19 |
| M2-Q13c 模式 B／C | B1：M2 期間維持未啟用（理由同上傳） | 17:19 |

### API（`app/api/routes/certificates.py`、`app/api/routes/auth.py`）

| 方法與路徑 | 權限與範圍 | 說明 |
| --- | --- | --- |
| `GET /api/certificates/download-options` | `cert.read` | 含私鑰下載是否啟用、PFX 密碼長度、演算法、理由上限、重新驗證時效（給 WP-7） |
| `GET /api/certificates/{id}/versions/{version_id}/download?format=` | `cert.read`；讀取範圍 | `cert`、`chain`、`fullchain`（預設）、`der`；沒有中繼時 `chain` 回 409 `no_intermediates` |
| `POST /api/certificates/{id}/versions/{version_id}/key-download` | `cert.key_download`；憑證的**每一個** Site 都在範圍內，共用憑證只限整個客戶範圍（M2-Q02 A） | body：`format`（`key`、`bundle`、`pfx`）、`reason`、`pfx_password`、`pfx_algorithm`（`aes256`、`3des`） |
| `POST /api/auth/reauth` | 登入即可 | body 為 `code` 或 `password` 二擇一（見下方） |

- 任何版本都能下載（回滾時可取舊版）。版本不屬於這張憑證時回 404。
- 回應：`Content-Disposition: attachment`（檔名為「憑證名稱-v版本號」加副檔名，非 ASCII 字元另以 RFC 5987 `filename*` 提供）、`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`。
- 含私鑰下載的檢查順序：權限與範圍（看不到 404、看得到不能下載 403）→ 部署開關（403 `private_key_download_disabled`）→ 重新驗證（403 `{code: "reauth_required"}`）→ 理由（422 `reason_required`、`reason_too_long`，去頭尾空白後 1～500 字）→ PFX 密碼（422 `pfx_password_required`、`pfx_password_length`）→ 解密並產生檔案 → 寫稽核並 commit → 回傳。理由與密碼在路由內檢查（不交給 schema），這些失敗才會寫進稽核。

### 重新驗證（M2-Q03 C）

| 項目 | 做法 |
| --- | --- |
| 有 TOTP 的帳號 | 只能用 `code`；送 `password` 回 400 `{code: "totp_required"}`（不能用較弱的方式） |
| 沒有 TOTP 的本機帳號 | 只能用 `password`；成功時寫 `user_session.password_reauth_at`（migration `0007`），**不**寫 `totp_verified_at`，所以 `require_recent_totp()`（日後檢視設備帳密等）不會被密碼放行 |
| 沒有 TOTP 的外部帳號 | 403 `{code: "totp_not_enabled"}`，畫面引導到個人設定綁 TOTP |
| 判斷 | `key_download_reauth_method()`（`app/api/deps.py`）：`totp_verified_at` 在時效內 → `totp`；或帳號為本機、沒有 TOTP，且 `password_reauth_at` 在時效內 → `password`。帳號之後啟用 TOTP，密碼驗證就不再算數。在下載路由的稽核區塊內呼叫，拒絕也會寫稽核 |
| 密碼錯誤 | 400 `invalid_password`，計入帳號鎖定（沿用登入的 `count_failure` 與密碼規則門檻）；達到門檻時帳號鎖定，**並撤銷這個 session**。帳號鎖定中回 403 `{code: "account_locked"}` |
| 登入時的 TOTP | 以 TOTP 登入時 `totp_verified_at` 為登入時間（M1 既有行為），所以登入後 5 分鐘內不必再驗 |
| 稽核 | `auth.reauth` 的 `details.method`（`totp`／`password`）；密碼錯誤另記 `session_revoked` |

### 檔案（`app/certs/export.py`、`app/services/cert_download.py`）

- `export.py` 是純函式，不碰資料庫與 vault。私鑰明文只存在於 `cert_download.build_key_file()` 從 `open_cert_key(..., KeyUse.DOWNLOAD)` 取出到產生檔案之間；不進例外、repr、log。Python 無法保證清除記憶體（r2.5 2.3.6），不宣稱已清除。
- `open_cert_key` 的呼叫端只有 `services/cert_download.py`，列在 `tests/test_cert_keys.py` 的 `ALLOWED_OPEN_CALLERS`。
- PBKDF2 次數：AES-256 為 50,000；3DES 為 2,048（OpenSSL 舊預設，讓舊設備讀得到）。cryptography 50.0.2 產生的兩種 PFX，OpenSSL 3.0.13 不加 `-legacy` 都讀得出來（雲端實測）。

### 稽核（M2-Q20 R1、Q-33 B）

| 情境 | 處理 |
| --- | --- |
| 動作 | 公開格式 `certificate.download`；含私鑰格式 `certificate.key_download` |
| 正常 | 先產生檔案，再寫稽核並 commit，最後回傳。稽核的意思是「已放行」，不代表使用者已收到 |
| 稽核寫入失敗 | fail-closed：commit 失敗時例外直接往外丟，不回傳檔案 |
| 傳輸中斷 | 接受，不另記 |
| TOTP 碼重放 | M1 的 `totp_last_step` 防重放 |
| 驗證消耗與稽核 | R1 下下載不消耗驗證，沒有同交易問題 |
| 失敗嘗試 | `Auditor.action()` 另開交易寫失敗紀錄（權限、範圍、開關、重新驗證、理由、密碼、解密失敗），原因只寫代碼 |
| 併發 | 稽核寫入以 `pg_advisory_xact_lock` 序列化；檔案在取鎖前產生 |
| 每個 Site 一筆 | 沿用 WP-3 的 `site_ids` |
| `details` | `format`、`version_no`、`fingerprint`、`site_ids`；含私鑰格式另有 `reauth_method`、`justification`（理由）、`pfx_algorithm`。不含私鑰、PFX 密碼、檔案內容；鍵名避開 `key`、`password`（依鍵名遮蔽） |

### 傳輸路徑（M2-Q13c）

| 項目 | 做法 |
| --- | --- |
| 部署開關 | `CRX_CERT_KEY_DOWNLOAD_ENABLED`，程式、Compose、`.env.example` 預設 `false`，和上傳開關分開。只控制 key、合併檔、PFX（含 PFX 下載密碼）；公開格式不受影響 |
| nginx | `location /api/certificates` 加 `proxy_max_temp_file_size 0`（回應不寫 `proxy_temp`；緩衝滿時等待用戶端）與 `proxy_buffers 16 16k`、`proxy_buffer_size 16k` |
| 實測（2026-12-04，雲端工作環境） | 以 repo 的 nginx 設定（nginx 1.30.8）對測試 upstream 取 20 MB 回應並限速：`/api/certificates/.../download` 與 `.../key-download` **沒有**寫暫存檔紀錄；對照組 `/api/users` 記錄 `an upstream response is buffered to a temporary file` |
| 實測（2026-12-04 20:48，crx-dev，PR #21 合併後，`crx-dev-wp4-check.sh`） | 34 項全部通過：四種公開格式 200 且內容正確、`no-store`＋`attachment`；key（PKCS#8）、合併檔、PFX AES-256（MAC SHA-256）與 3DES（MAC SHA-1）OpenSSL 讀得出來、私鑰成對、含中繼不含根；PFX 密碼太短與理由空白回 422；`/api/certificates` 的 nginx 暫存檔紀錄 0 → 0、`proxy_temp` 沒有檔案；稽核成功 4 筆、失敗 2 筆，details 不含 PFX 密碼 |
| **M2-Q13c Gate（模式 A）** | **通過**：專案負責人依上列實測確認（2026-12-04 20:48）。模式 A 的正式部署可打開 `CRX_CERT_KEY_DOWNLOAD_ENABLED`（key、合併檔、PFX、PFX 下載密碼）；模式 B／C 仍未啟用 |
| 含私鑰格式只用 POST | 理由與 PFX 密碼在 JSON body，不進網址與存取紀錄 |

### 已知限制

- 含私鑰下載的權限判斷用 `can_change(..., cert.key_download, ...)`，與修改憑證同一套 Site 規則。
- 理由寫進稽核 `details.justification`，使用者若在理由中填入機密，稽核會照存；畫面（WP-7）要提醒。
- `download-options` 只看 `cert.read`；能不能下載私鑰要實際呼叫才知道（依每張憑證的 Site 而定）。

## M2 WP-5：鏈補齊（2026-12-04）

範圍：M2 的第五個工作包。專案負責人於 2026-12-04 22:23 核准 WP-5 計畫（AUTH-WP-5，「全部核准」，含同客戶已存的中繼可當候選、匯入也改用 C1 規則、限制值寫成常數、分支名稱）。時間為台北時間。

### 前置決策

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| M2-Q05 由誰抓、何時抓 | **W＋T1**：AIA 只由 worker 經 `app/egress` 抓；使用者對某個版本按一次「補齊鏈」才抓（不在匯入時自動抓） | 20:59 |
| M2-Q22 網路政策 | **P2：私有網段預設允許**。沿用 IdP 的位址防護（擋 loopback、link-local／雲端 metadata、多播、保留位址、平台自己的 Docker 網段），RFC 1918／ULA 允許，因為企業內部 CA 常放在私有網段。**SSRF 風險比只允許公網高**：AIA 網址來自憑證內容，有心人可以做一張指向內部主機的憑證；緩解是只用 GET、不帶認證、不回傳回應內容、只回結果代碼，且每次補齊都寫稽核 | 20:56 |
| M2-Q06b 信任來源 | **S1**：M2 只確認順序與每一層簽章，不做信任評估；各平台信任庫在 M3 | 21:25 |
| M2-Q06c 交互憑證 | **C1**：先選能接到自簽根的路徑，再選最短的，再選「最早到期的那張」最晚到期的；匯入（WP-3）一起改用 | 21:25 |
| 補齊後的鏈 | **V1**：改寫該版本的 `chain_der`；葉、私鑰、指紋、版本號都不變，也不另存新版本 | 20:57 |

### 鏈建構規則（`app/certs/chain.py`，M2-Q06c C1）

- 列出所有可行路徑（深度受憑證張數上限限制，最多 256 條），依序比較：接到自簽根 → 張數較少 → 路徑上最早到期的那張較晚到期 → 葉憑證的簽發者較晚到期 → 指紋（結果與輸入順序無關）。
- 其餘規則與 WP-2 相同：簽章不符不接、無法驗證的簽章只在唯一候選時接並拒絕、根不存進 `chain_der`、沒接到根時警告 `missing_intermediate`、接到根時列資訊 `root_not_stored`。
- 「葉憑證的簽發者較晚到期」是實作時補的第四順位【判讀】：兩條路徑最早到期的都是根（同一天）時，仍選較新的交互憑證，WP-2 既有測試的結果因此不變。
- 匯入改用這套規則後，既有測試的結果都沒有改變。

### API（`app/api/routes/certificates.py`、`app/services/chain_completion.py`）

`POST /api/certificates/{id}/versions/{version_id}/complete-chain`：`cert.write`，憑證的每一個 Site 都在範圍內，共用憑證只限整個客戶範圍（同修改憑證）。沒有 body。

1. 權限與範圍（看不到 404、看得到不能改 403），讀出葉、目前的 `chain_der` 與同客戶的中繼，然後 commit 結束這段讀取交易：等待 worker 時不持有交易或資料列鎖。
2. 候選：`stored`（該版本目前的中繼）、`tenant`（同客戶任何版本存過的中繼，不跨客戶；只取名稱接得上葉的那些，沒選上的不列警告）、`aia`（worker 抓到的）。`tenant`、`aia` 候選先通過 WP-2 的憑證檢查（有效期、金鑰類型與長度、簽章演算法），沒通過的不用，列在回應的 `excluded`。
3. 先離線建鏈；沒接到自簽根時送 `aia_fetch {version_id}` 到一般佇列，最多等 35 秒，再加上抓到的憑證重建一次。根不會存進 `chain_der`，所以實際上幾乎每次都會請 worker 抓。
4. 重新以 `FOR UPDATE` 讀出憑證與版本，再檢查一次權限與範圍（等待期間 Site 可能改了）。`chain_der` 和步驟 1 讀到的不同時回 409 `chain_changed`。
5. 新鏈整條再照匯入的規則檢查；有拒絕項時回 422 `certificate_rejected`，不改寫。和原本不同才改寫 `chain_der`。
6. 回應：`changed`、`root_reached`、`before`／`after`（每張的主體、指紋、到期日、來源 `stored`／`tenant`／`aia`）、`root`、`aia`（每個網址的 `url`、`host`、`code`）、`findings`（新鏈的警告與資訊）、`excluded`、`version`。

錯誤：worker 無法使用 503 `egress_unavailable`、等待逾時 504 `egress_timeout`、409 `chain_changed`、422 `certificate_rejected`。

### AIA 抓取（`app/egress/aia.py`，M2-Q22 P2）

| 項目 | 做法 |
| --- | --- |
| 誰抓 | worker 的一般佇列（不是登入用的 `crx:auth`），job `aia_fetch`，不重試。佇列只帶版本 id；worker 讀出該版本的葉與中繼（只讀，不寫資料庫，連線前就關閉 session），從**已存的鏈最上面那張**的 caIssuers 開始往上抓 |
| 位址 | 沿用 `app/egress/guard` 的 `is_blocked`；IPv4-mapped 與 NAT64（`64:ff9b::/96`）另外取出內嵌的 IPv4 再檢查。名稱解析出的每個位址都要通過，連線到檢查過的位址，`Host` 與 SNI 用原名 |
| 協定 | `http`、`https`；其他（含 `ldap://`）略過並記 `aia_unsupported_scheme`，不計入網址上限 |
| 轉址 | 最多 3 次，每一跳重新檢查協定與位址；第 4 次記 `aia_too_many_redirects` |
| 上限（常數） | 每個回應 256 KB；每個請求 `CRX_EGRESS_TIMEOUT_SECONDS`；整個工作 30 秒（`JOB_SECONDS`，arq 在 35 秒強制停止）；最多抓 5 個網址、往上 5 層；遇到自簽憑證停止；所有回應合計最多保留 16 張憑證 |
| 內容 | 不看 `Content-Type`，依內容判斷 DER、PEM、PKCS#7 |
| Proxy | 不使用（`trust_env=False`） |
| 結果代碼 | `ok`、`aia_unsupported_scheme`、`egress_not_allowed`、`egress_unreachable`、`egress_timeout`、`aia_http_error`、`aia_too_large`、`aia_unparseable`、`aia_too_many_redirects`。不記回應內容 |

### 稽核（Q-33 B）

| 項目 | 做法 |
| --- | --- |
| 動作 | `certificate.chain_complete`；成功（含沒變）與失敗都寫，每個 Site 一筆 |
| `details` | `version_no`、`changed`、`before`／`after`（中繼指紋清單）、`root_reached`、`sources`（`tenant`、`aia` 各用了幾張，含根）、`aia_hosts`（`host` 與 `result`）、`findings`（新鏈的代碼）、`excluded`（沒通過檢查的代碼）、`site_ids` |
| 鍵名 | 每個網址的結果記為 `result`，不用 `code`：稽核依鍵名遮蔽，含 `code` 的鍵會變成 `***`（M1d）。不記完整網址 |
| 失敗 | 權限、範圍、`egress_unavailable`、`egress_timeout`、`chain_changed`、`certificate_rejected`，原因只寫代碼 |

### 已知限制

- worker 從已存的鏈開始抓：若離線補齊用到了同客戶的中繼，worker 仍從已存的最上面那張開始，可能重抓一次同一張（多用一個網址額度）。
- Python 把 `::/8` 視為保留位址，`64:ff9b::/96` 因此整段被擋，包含內嵌公網 IPv4 的 NAT64 位址；只有 NAT64 的網路環境抓不到 AIA。
- 同客戶的中繼可能來自操作者看不到的 Site（公開資料，已核准，AUTH-WP-5 第 11 節第 2 項）。
- 同客戶的中繼每次補齊都整批讀出（去重後），客戶的中繼很多時較慢；M2 不另設上限。
- `https` 的 AIA 網址用 httpx 預設的 CA 清單（certifi）驗證伺服器憑證，企業內部 CA 簽的 https 伺服器會失敗（`egress_unreachable`）；AIA 通常是 `http`。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #22，2026-12-05 01:05（main 045d79f） |
| 實測（2026-12-05 01:13，crx-dev，`crx-dev-wp5-check.sh`） | 19 項中 18 項通過。唯一未通過的是腳本的預期寫錯：指向 loopback 的憑證，中繼由同客戶已存的中繼補上（`tenant`），是 S1 規則的正確行為；腳本已修正。AIA 請求的來源是 worker 的位址，確認 api 不連外 |
| 環境注意 | crx-dev 的 UFW 預設擋容器連到主機的埠，測試用的 AIA 伺服器開在主機上時，要暫時允許 worker 網段連到該埠，測完刪除這條規則 |

## M2 WP-6：自簽與 CSR（2026-12-05）

範圍：M2 的第六個工作包。專案負責人於 2026-12-05 01:43 核准 WP-6 計畫（AUTH-WP-6，「全部核准」，含 `csr_request` 欄位與約束、自簽與 CSR 不受私鑰上傳開關限制、既有憑證的新自簽版本端點、分支名稱）。時間為台北時間。

### 前置決策

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| M2-Q07 平台內部 CA | **B**：不做（沿用） | 2026-12-03 13:17 |
| M2-Q12a CSR 的歸屬與狀態 | **R1**：CSR 一律屬於一張憑證。新憑證在建 CSR 時建立（暫時沒有版本），換發掛在既有憑證上；簽回的憑證以「匯入新版本」上傳到同一張憑證並自動配對 | 01:16 |
| M2-Q12b 自簽限制 | **S1**：有效期預設 365 天、上限 825 天、下限 1 天；EKU 一律 `serverAuth`，可加 `clientAuth`；Key Usage 依金鑰類型固定；不開放 CA；金鑰類型 RSA 2048／3072／4096、ECDSA P-256／P-384；SAN 至少一個 | 01:21 |
| 權限（M2-Q02） | 自簽、產生 CSR、上傳簽回、取消 CSR 都是 `cert.write`，範圍規則同匯入；列出與下載 CSR 是 `cert.read` | 沿用 |

### 資料表 `csr_request`（migration `0008`，D-5）

| 欄位 | 說明 |
| --- | --- |
| `id` | `uuidv7()` |
| `tenant_id`、`certificate_id` | 複合外鍵 → `certificate(id, tenant_id)`，客戶一定一致；刪憑證時一起刪 |
| `algorithm` | VARCHAR＋CHECK：`rsa2048`、`rsa3072`、`rsa4096`、`ec_p256`、`ec_p384`。不叫 `key_type`：稽核依鍵名遮蔽含 `key` 的鍵（M1d） |
| `subject_dn`、`san` | RFC 4514；JSONB 陣列，格式同 `cert_version.san` |
| `csr_der` | CSR 本身 |
| `public_key_sha256` | SubjectPublicKeyInfo 的 SHA-256（小寫十六進位），配對用，不必解密私鑰 |
| `private_key_enc` | vault 密文；只有 `pending` 時有值 |
| `status` | VARCHAR＋CHECK：`pending`、`completed`、`cancelled`。沒有自動過期 |
| `version_id` | 配對建立的版本；複合外鍵 → `cert_version(id, certificate_id)`，一定是同一張憑證的版本 |
| `created_by` | 外鍵 → `app_user`，`ON DELETE SET NULL` |
| `created_at`、`closed_at` | `closed_at` 為完成或取消的時間 |

約束：`pending` ⇔ 有私鑰密文、`completed` ⇔ 有 `version_id`、`pending` ⇔ 沒有 `closed_at`（CHECK）；每張憑證最多一張 `pending`（部分唯一索引 `uq_csr_request_pending`）；索引 `(tenant_id, public_key_sha256)`。

### 產生（`app/certs/issue.py`）

- 純函式，不碰資料庫與 vault。輸入檢查（`check`）在 api 程序先做；產生私鑰與簽章在 WP-3 的解析子程序執行（同一個程序池、同時處理上限與 CPU／記憶體上限），不送 worker，私鑰不經過 Valkey。子程序回傳 PKCS#8 DER，api 立即交給 vault。
- 自簽：Subject＝Issuer；`notBefore` 為現在減 5 分鐘（容忍設備時鐘誤差），`notAfter` 為 `notBefore` 加有效天數（整段不超過 825 天）；BasicConstraints `CA:FALSE`（critical）；Key Usage（critical）RSA 為 `digitalSignature`＋`keyEncipherment`、ECDSA 為 `digitalSignature`；EKU；SAN；SKI 與 AKI；隨機序號（`x509.random_serial_number()`，159 位元）；簽章 SHA-256，P-384 用 SHA-384。
- 產生的自簽憑證照匯入的 WP-2 檢查跑一次，結果（例如有效期短於到期提醒天數時的 `expiring_soon`）和匯入一致；有拒絕項時不儲存。
- CSR：Subject＋SAN 擴充，簽章規則同上；不帶有效期、EKU、Key Usage（由 CA 決定）。
- Subject：CN、O、OU、L、ST、C，依 RFC 5280 長度上限（CN／O／OU 64、L／ST 128）；C 必須是兩個大寫英文字母；不接受控制字元；前後空白去掉。全部空白時以第一個長度 ≤ 64 的 SAN 當 CN（避免空的 Subject／Issuer），沒有就拒絕。順序 C、ST、L、O、OU、CN。
- SAN：只接受 `dns`、`ip`，1～100 個，去重。DNS 轉小寫、去掉結尾的點；只接受 ASCII（國際化網域請填 `xn--` 形式）；每段 1～63 字元、英數與連字號、不以連字號開頭或結尾；總長 ≤ 253；萬用字元只能是最左邊整段 `*.`，且後面至少兩段。IP 以標準寫法儲存。
- 錯誤碼（422）：`invalid_subject`、`invalid_san`、`validity_out_of_range`、`invalid_usage`（EKU 缺 `serverAuth` 或重複）。

### vault（核心程式）

- 新增 `CsrKeyRef(tenant_id, csr_id)`，purpose `csr_request.key:{tenant}:{csr}`；`seal_cert_key` 接受兩種 ref。
- `rewrap_cert_key` 的目標只能是版本（`CertKeyRef`）：金鑰只會從 CSR 移進版本，不會反向或移到另一張 CSR。
- `open_cert_key` 只接受 `CertKeyRef`：CSR 的私鑰沒有任何取出途徑，只能在配對時重新加密成版本的密文。`ALLOWED_OPEN_CALLERS` 不變。

### API

| 方法與路徑 | 說明 |
| --- | --- |
| `POST /api/certificates/self-signed` | 新憑證＋第一個自簽版本（來源 `self_signed`，自動成為目前版本）。body：`tenant_id`、`name`、`tags`、`site_ids`、`expiry_notify_days`、`algorithm`（預設 `rsa2048`）、`subject`、`san`、`validity_days`（預設 365）、`eku`（預設 `["server_auth"]`）。回應同匯入 |
| `POST /api/certificates/{id}/versions/self-signed` | 既有憑證的新自簽版本；不自動成為目前版本（M2-Q11），憑證還沒有目前版本時例外 |
| `POST /api/certificates/csr` | 新憑證（沒有版本）＋待簽 CSR；回應 `certificate`、`csr`、`pem` |
| `POST /api/certificates/{id}/csrs` | 既有憑證換發；已有待簽 CSR 時 409 `csr_pending` |
| `GET /api/certificates/{id}/csrs` | 這張憑證的 CSR，新的在前（不含私鑰與 CSR 內容） |
| `GET /api/certificates/{id}/csrs/{csr_id}/download` | CSR PEM（`application/pkcs10`、`no-store`、attachment）；任何狀態都可下載 |
| `POST /api/certificates/{id}/csrs/{csr_id}/cancel` | 取消待簽 CSR 並清除私鑰密文；不是 `pending` 時 409 `csr_not_pending` |

- 權限與範圍：建立新憑證的檢查同匯入（`tenant_id`、`unknown_site`、名稱重複 409、Site 管理員不能建立共用憑證）；既有憑證的動作同修改憑證（看不到 404、看得到不能改 403），並鎖住憑證列，配對、取消與建立 CSR 因此不會互相競爭。
- 程序池滿：503 `import_busy`；子程序失敗或超過資源上限：500 `issue_failed`。
- 私鑰上傳開關：自簽與 CSR 的私鑰由平台產生、不經網路上傳，不受 `CRX_CERT_KEY_UPLOAD_ENABLED` 限制；之後的含私鑰下載仍受 `CRX_CERT_KEY_DOWNLOAD_ENABLED` 管。
- 沒有版本的憑證：清單與明細照常顯示（`current_version` 為 null）；`expires_before` 篩選不會列出。

### 配對（`POST /api/certificates/{id}/versions`）

上傳內容沒有私鑰時，依序：

1. 這張憑證待簽的 CSR，公鑰（SPKI 的 SHA-256）相同 → 用 CSR 的私鑰（vault 重新加密成版本的密文），版本來源 `csr`、`key_reused` 為 false；CSR 變 `completed`，記下 `version_id` 與 `closed_at`，清除私鑰密文。
2. 沿用舊版本私鑰（WP-3）。
3. 都沒有 → 422 `private_key_missing`（既有）。

只在同一張憑證內配對，不跨憑證、不跨客戶；已取消或已完成的 CSR 不再配對。憑證還沒有目前版本時（用 CSR 建立的新憑證），這個版本自動成為目前版本，不論來源。簽回的憑證照一般匯入的 WP-2 檢查；可以只上傳葉，之後用 WP-5 補齊鏈。附私鑰的上傳照舊，受私鑰上傳開關管制，也不會配對 CSR。

### 稽核（Q-33 B，每個 Site 一筆）

| 動作 | `details` |
| --- | --- |
| `certificate.create`（自簽） | `name`、`source`＝`self_signed`、`algorithm`、`san_count`、`validity_days`、`eku`、`findings`、`made_current`、`subject`、`version_no`、`fingerprint`、`reused_from_version` |
| `certificate.create`（CSR） | `name`、`source`＝`csr`、`algorithm`、`san_count`、`csr_id`、`subject` |
| `certificate.version_create`（自簽） | `source`、`algorithm`、`san_count`、`validity_days`、`eku`、`findings`、`made_current`、`subject`、`version_no`、`fingerprint`、`reused_from_version` |
| `certificate.version_create`（上傳） | 既有欄位＋`made_current`；配對時另有 `source`＝`csr`、`csr_id` |
| `certificate.csr_create` | `algorithm`、`san_count`、`csr_id`、`subject` |
| `certificate.csr_download` | `csr_id`、`status` |
| `certificate.csr_cancel` | `csr_id` |

不記私鑰與 CSR 內容；鍵名避開 `key`、`password`、`code`、`token`。失敗也寫，原因只寫代碼。

### 已知限制

- 待簽 CSR 不會自動過期，也沒有排程清理；取消要由使用者操作。
- 只支援 ASCII 網域名稱（IDN 請先轉成 `xn--` 形式）。
- 自簽憑證的有效期從現在減 5 分鐘起算，所以剩餘天數比設定的少 5 分鐘。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #23，2026-12-05 09:44（main ee7b8fa） |
| 實測（2026-12-05 09:50，crx-dev，`crx-dev-wp6-check.sh`） | 39 項全部通過。第一次執行 38／39：唯一未通過的是腳本存 CSR 時多寫了一個換行，與 API 下載的內容比對不一致；腳本修正後重跑全部通過 |

## M2 WP-7：憑證庫畫面（2026-12-05）

範圍：M2 的第七個工作包。專案負責人於 2026-12-05 10:38 核准 WP-7 計畫（AUTH-WP-7，「全部核准」：範圍與做法、分成 WP-7a／7b／7c 三個 PR 依序進行、WP-7a 的後端增補、不做清單匯出、客戶的緊急天數欄位）。時間為台北時間。

| 步驟 | 分支 | 內容 |
| --- | --- | --- |
| WP-7a 清單與明細 | `feat/m2-wp7a-cert-list` | 客戶的緊急天數、到期狀態、清單 API 增補、清單頁、明細頁（已合併 PR #24） |
| WP-7b 建立憑證 | `feat/m2-wp7b-cert-create` | 匯入、自簽、CSR 的畫面；明細頁的新版本與 CSR（已合併 PR #25） |
| WP-7c 下載與補齊鏈 | `feat/m2-wp7c-cert-download` | 下載對話框、補齊鏈的畫面（已合併 PR #26） |

不做：綁定數、推送狀態與推送按鈕、影響範圍（M4）；鏈圖與鏈的檢查（M3，M2-Q14 選項 1）；刪除與引退（另排）；清單匯出（畫面樣稿有，設計 v5 A3 沒列）；Site 層級的到期門檻。

### 前置決策

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| M2-Q14 明細頁範圍 | **選項 1**：只做 M2 已有資料的部分，鏈以清單呈現，依賴 M4 的欄位與區塊不顯示 | 2026-12-03 13:37 |
| Q-27 到期門檻 | **E2**（建議為 E1，專案負責人選 E2）：「即將到期」＝剩餘天數 ≤ 門檻（憑證的 `expiry_notify_days`，沒有就用客戶的 `expiry_threshold_days`）；「緊急」＝剩餘天數 ≤ 客戶的緊急天數（新欄位，預設 7，可設定）；Site 覆寫 M2 不做 | 2026-12-05 10:00 |

### 客戶的緊急天數（migration `0009`，D-5）

- `tenant.expiry_urgent_days`：整數，`NOT NULL`，預設 7；CHECK `1～365` 且 ≤ `expiry_threshold_days`（等於時沒有「即將到期」段）。既有客戶設為 7，門檻小於 7 的設為門檻。
- `/api/tenants` 的建立、修改、讀取都帶這個欄位。建立時沒給：7，門檻小於 7 時用門檻。修改後的組合違反規則時 422 `urgent_days_above_threshold`（只降門檻、不降緊急天數也會被擋）；`null` 視為不修改。
- 權限與稽核沿用 `tenant.update`／`tenant.create`；修改寫進 `tenant.update` 的 `changes`（變更前後值）。不新增權限。
- 畫面：客戶清單多一欄「緊急天數」，建立與編輯表單在「到期提醒」下面多一欄。

### 到期狀態（`app/certs/expiry.py`、`app/services/cert_list.py`）

| 狀態 | 條件 | StatusBadge |
| --- | --- | --- |
| `expired` 已過期 | 剩餘天數 < 0 | `expired`（桃紅，菱形） |
| `urgent` 緊急 | 0 ≤ 剩餘天數 ≤ 緊急天數 | `urgent`（橘，方形） |
| `soon` 即將到期 | 緊急天數 < 剩餘天數 ≤ 門檻 | `soon`（黃，圓形） |
| `valid` 有效 | 剩餘天數 > 門檻 | `valid`（綠，圓形） |
| `no_version` 待簽回 | 沒有目前版本（用 CSR 建立的新憑證） | `unknown`（灰，空心圓） |

- 剩餘天數＝目前版本的 `not_after` 減現在，以整天無條件捨去（過期一小時是 `-1`）。
- 門檻：憑證自己的 `expiry_notify_days`，沒有就用客戶的 `expiry_threshold_days`。緊急天數只在客戶層級；憑證門檻小於緊急天數時沒有「即將到期」段。
- 在資料庫用同一個 SQL 運算式算（清單、篩選、排序、張數都用它），結果與 `expiry_status()` 一致（測試逐一比對邊界）。前端不自己算。

### 清單 API（`GET /api/certificates` 等）

| 項目 | 內容 |
| --- | --- |
| 回應增加 | `days_remaining`、`expiry_status`、`threshold_days`、`urgent_days`、`version_count`、`pending_csr`；所有回傳憑證的端點（含匯入、自簽、修改）都帶 |
| 篩選增加 | `status`（可重複）、`issuer`（目前版本的簽發者 DN；`self_signed` 代表自簽，即 Subject 與 Issuer 相同）、`intermediate`（目前版本存的鏈裡有這個 SHA-256 指紋的中繼）、`expires_after`。`q` 擴大到名稱、Subject、SAN 的值、序號、指紋（序號與指紋可含冒號與空白，大小寫不拘；萬用字元照字面比對） |
| 排序 | `sort=days`（預設，剩餘天數少的在前，沒有版本的在最後）、`sort=name` |
| `GET /api/certificates/summary` | 同樣篩選下各狀態張數與總數；忽略自己的 `status` 篩選（狀態鈕的張數） |
| `GET /api/certificates/issuers` | 同樣篩選下依目前版本簽發者分組的張數，自簽合成一列（`issuer_dn` 為 null）；忽略自己的 `issuer` 篩選；沒有版本的憑證不列入 |
| `GET /api/certificates/{id}/versions/{version_id}/chain` | 該版本存的葉與中繼，葉在前：類型、Subject、Issuer、是否自簽、指紋、序號、有效期。不做 M3 的鏈檢查 |

都從 `read_filter` 開始（範圍外的憑證不會被列出或計數），讀取不寫稽核（M1a）。測試涵蓋跨客戶讀不到（清單、張數、簽發者、鏈、明細）與 Site 範圍的讀取。

### 畫面（WP-7a）

- 側欄在「首頁」下面加「憑證」（`cert.read`）；路由 `/certificates`、`/certificates/:id`（`meta.parent: 'certificates'`）。
- 清單：狀態鈕（附張數，點一下篩選，再點取消）、搜尋、客戶（系統管理員或多客戶時）、Site、簽發者（附張數）、標籤、到期日區間、排序；條件存在網址。伺服器端分頁。欄位：名稱、客戶、Subject CN、簽發者、到期日、剩餘天數、狀態、版本數、Site、標籤（預設隱藏）、SHA-256 指紋、操作「詳細」。
- 明細：狀態與剩餘天數、客戶、Site、標籤、到期提醒（自己的或沿用客戶）、緊急天數、目前版本的 Subject／SAN／簽發者／有效期／序號／指紋；「編輯」（名稱、標籤、Site、到期提醒天數；`cert.write` 且符合規則 A 才顯示）。版本表：來源、有效期、沿用私鑰、中繼憑證數、指紋；「憑證鏈」開啟鏈清單，「設為目前版本」需確認。稽核紀錄（有 `audit.read` 才顯示）：最近 50 筆，連到稽核 Log 的完整查詢。
- 前端的規則 A 判斷在 `src/auth/permissions.ts` 的 `canChangeCertificate`（與 `app/certs/scope.py` 的 `can_change` 相同），只決定畫面是否顯示按鈕。
- 按鈕依 D5 過渡期：主要按鈕、`ActionButton`、表格內 `tableButton()`；沒有新增 secondary／text／quaternary 按鈕。
- 稽核 Log 的分類加「憑證」（`certificate.`），憑證相關動作都有中文名稱。
- `pages.spec.ts`：模擬 API 加上憑證端點；表格清單（每個 `tableKey` 都要列出）加上 `certificates`、`cert_versions`、`certificate_audit`。按鈕規則與白名單沒有修改。

### 畫面（WP-7b）

前端只用既有的 API（WP-3 匯入、WP-6 自簽與 CSR），後端沒有修改。

| 畫面 | 內容 |
| --- | --- |
| 清單頁頁首 | 有 `cert.write` 時顯示主要按鈕「匯入憑證」與 `ActionButton`「建立自簽」「產生 CSR」。私鑰上傳開關（M2-Q13）關閉時，「匯入憑證」停用並標示「未啟用」（新憑證一定要附私鑰，M2-Q10） |
| 建立頁 `/certificates/new/import`、`/new/self-signed`、`/new/csr` | 基本資料（客戶：系統管理員或可寫多個客戶時才選；名稱；Site：只列可寫的 Site，不選＝整個客戶共用；標籤；到期提醒天數），再加各自的欄位。路由需要 `cert.write`，`meta.parent: 'certificates'` |
| 匯入 | 選檔或拖放，可多檔（PEM、DER、PKCS#7、PFX／P12、私鑰）＋密碼。送出前先依 `GET /api/certificates/import-options` 的上限檢查檔案數、總大小、密碼長度（API 會再檢查）。被拒絕（`422 certificate_rejected`）時列出每一項原因，不建立任何資料；成功時列出警告與資訊 |
| 自簽 | 金鑰類型（RSA 2048／3072／4096、ECDSA P-256／P-384）、SAN（一行一個；IPv4 與含冒號的值視為 IP，重複的去掉）、Subject（CN、O、OU、L、ST、C；C 轉大寫）、有效天數（1～825，預設 365）、clientAuth 勾選（serverAuth 一律包含） |
| CSR | 同自簽但沒有有效天數與用途；建立後顯示 PEM，可複製或下載（下載經 API，寫 `certificate.csr_download` 稽核） |
| 明細頁「版本」 | `ActionButton`「匯入新版本」「自簽新版本」（`cert.write` 且符合規則 A）。匯入新版本可不附私鑰：先配對待簽回的 CSR，否則沿用舊版本的私鑰；私鑰上傳關閉時對話框說明只能上傳不含私鑰的憑證。新版本只有在憑證還沒有版本時才自動成為目前版本（M2-Q11），結果訊息會說明 |
| 明細頁「CSR」 | 這張憑證的 CSR 清單（建立時間、狀態、Subject、SAN、金鑰類型、簽回後的版本、結束時間）；「下載」；待簽回的可「取消 CSR」（危險樣式＋確認對話框）。沒有待簽回的 CSR 時顯示「產生換發 CSR」，名稱預設帶入目前版本 |

- 檢查結果的代碼（WP-2 的 `IssueCode`）都翻成中文說明，帶入上限、檔案位置（從 1 起算）、日期、Subject 等細節；嚴重度用 StatusBadge：拒絕＝紅（`critical`，DS「憑證無效」）、警告＝黃（`soon`）、資訊＝灰（`unknown`）【判讀】。
- 憑證畫面的錯誤訊息先查 `certs.errors`（例如 `vault_unavailable` 在這裡說「無法儲存私鑰」，共用表的文字是兩階段認證用的），沒有再用共用的 `errors`。
- 檔案在瀏覽器讀成 base64 放進 JSON（API 既有格式），檔名不送出。密碼只在送出的那一次使用，送出後（成功或失敗）立即清空。
- `ApiError` 多帶結構化的 `detail`（被拒絕的匯入要讀 `findings`）；其他錯誤的處理不變。
- 清單頁有兩顆主要按鈕（「搜尋」與「匯入憑證」），與客戶、使用者清單頁的既有做法相同；DS「一個畫面最多一顆」的整理留給按鈕規範的另案（D5 過渡期）。
- `pages.spec.ts`：模擬 API 加上 `import-options` 與 CSR 清單；表格清單加上 `certificate_csrs`。按鈕規則與白名單沒有修改。

### 畫面（WP-7c）

前端只用既有的 API（WP-4 下載與重新驗證、WP-5 鏈補齊），後端沒有修改。

| 畫面 | 內容 |
| --- | --- |
| 明細頁版本表「下載」 | 每個版本都能下載（WP-4：回滾時可取舊版）。開啟下載對話框 |
| 下載對話框：不含私鑰 | 完整鏈（預設）、憑證、中繼、DER；版本沒有中繼時「中繼」停用並說明。只要 `cert.read`，直接下載 |
| 下載對話框：含私鑰 | 私鑰（PKCS#8）、合併檔、PFX。只在有 `cert.key_download` 且符合規則 A 時顯示（前端判斷只是方便，API 依每個 Site 再檢查）；部署開關（M2-Q13c）關閉時停用並標示「未啟用」。選了含私鑰格式才出現：提醒（檔案含私鑰、會寫稽核）、理由（必填，去頭尾空白後最多 `reason_max_length` 字，以字元計，與 API 相同；提醒理由會原樣寫進稽核，不要填機密）、PFX 密碼（`pfx_password_min_length`～`max`，可顯示）與加密方式（AES-256 預設、3DES 舊設備） |
| 重新驗證（M2-Q03 C） | 依 `/api/me`：有 TOTP 輸入驗證碼；沒有 TOTP 的本機帳號輸入登入密碼（提醒錯誤會計入鎖定）；沒有 TOTP 的外部帳號顯示說明與「前往啟用」連到兩階段認證設定，不能送出。送出時先 `POST /api/auth/reauth`，成功後再下載 |
| 免再驗證 | 這個分頁在 `reauth_max_age_minutes` 減 30 秒內驗證過，就不再顯示驗證欄位【判讀】：只是畫面提示，伺服器才是依據；伺服器回 `reauth_required` 時清除記錄並重新顯示欄位。以 TOTP 登入後 5 分鐘內伺服器其實不必再驗，但畫面不知道，仍會要求輸入（多驗一次無害） |
| 機密欄位 | PFX 密碼、驗證碼、登入密碼只在送出的那一次使用，成功或失敗都在 `finally` 清空；理由保留（失敗後不必重打）。含私鑰格式用 POST，理由與密碼不進網址 |
| 「憑證鏈」對話框 | 原本的鏈清單（WP-7a）搬成元件，下方加「補齊鏈」（`cert.write` 且符合規則 A）。等待時顯示「最多約 35 秒」。結果：摘要（已補齊並接到根／已完整沒變／補上部分仍接不到根／找不到可用的中繼）、補齊前後的中繼（主體、指紋、到期日、來源：原有／同客戶／AIA）、根憑證（不儲存）、每個 AIA 網址的結果、新鏈的檢查結果、未使用的候選 |
| 補齊失敗 | 503／504（worker 無法使用或逾時）說明可稍後再試；409 `chain_changed` 說明沒有寫入並重新載入鏈；422 `certificate_rejected` 列出檢查結果；其他顯示錯誤訊息 |

- 「補齊鏈」放在「憑證鏈」對話框，不放在版本表的每一列【判讀】：補齊前後要對照鏈的內容，表格的操作欄也不會太擠。計畫寫「版本表加『下載』『補齊鏈』」，這裡只有「下載」在表格上。
- 自簽的葉憑證：API 回 `root_reached: false`、`changed: false`（葉不算自己鏈上的根，也不會請 worker 抓），畫面改顯示「自簽憑證沒有上層憑證，不需要補齊」，不顯示「找不到可用的中繼」。自簽的判斷與清單相同（Subject 與 Issuer 名稱相同）。
- 下載完成後關閉對話框並重新載入稽核卡片；檔名用 API 的 `Content-Disposition`。
- `src/api/client.ts` 多一個 `downloadWith()`（任何 method 加 JSON body 的下載），`download()` 改成呼叫它；`authApi.reauth()` 對應既有的 `POST /api/auth/reauth`。
- 按鈕依 D5 過渡期：主要按鈕「下載」、`ActionButton`「取消」「補齊鏈」、表格內 `tableButton()`「下載」；沒有新增 secondary／text／quaternary 按鈕。
- `pages.spec.ts`：模擬 API 加上 `download-options`。按鈕規則與白名單沒有修改。

### 合併與實測

| 步驟 | 合併 | crx-dev 實測 |
| --- | --- | --- |
| WP-7a | PR #24，2026-12-05 11:22（main 685ac32），CI 全部通過 | 2026-12-05 21:18（main c7e9415）：`crx-dev-wp7a-check.sh` 25 項全部通過（緊急天數的設定與限制、清單的剩餘天數／狀態／排序、篩選與各狀態張數、簽發者分組、指紋搜尋、版本鏈、改緊急天數後狀態跟著變與 `tenant.update` 稽核） |
| WP-7b | PR #25，2026-12-05 12:49（main da99e3d），CI 全部通過 | 2026-12-05 21:22（main c7e9415）：`crx-dev-wp7b-check.sh api` 15 項全部通過（五組測試檔的匯入結果、被拒絕不建立資料、CSR 簽回配對、`certificate.create` 成功 4 筆／失敗 3 筆、失敗紀錄不含密碼）；手動清單由專案負責人回報完成 |
| WP-7c | PR #26，2026-12-05 20:29（main c7e9415），CI 全部通過 | 2026-12-05 23:56（main c7e9415）：`crx-dev-wp7c-check.sh` 的 `prep` 3 項、`check` 12 項（畫面下載的完整鏈、憑證、中繼、DER、私鑰、合併檔、PFX AES-256：格式、順序、不含根、私鑰成對）、`audit` 2 項（稽核不含 PFX 密碼；含私鑰下載都有理由與重新驗證方式 `totp`）全部通過。補齊鏈（沒有中繼的 y）：畫面顯示「已補上部分中繼憑證，但仍接不到根憑證」，補上的中繼來源「同客戶」，新鏈的檢查結果為「缺少中繼憑證」警告（根不在上傳中，WP-2 規則）。這次沒有從畫面下載 3DES 的 PFX；3DES 已在 WP-4 的 crx-dev 實測驗證，畫面的 3DES 下載在雲端工作環境實測過 |

### 已知限制

- 簽發者分組以 DN 字串比對；同一個 CA 換過 DN 寫法會分成兩列。
- 自簽的判斷是 Subject 與 Issuer 相同（名稱層級），不驗證簽章。
- 清單的 `q` 搜尋序號與指紋用部分比對，資料量很大時較慢；M2 不加索引。
- 匯入被拒絕後檔案保留在畫面上，密碼已清空，修正後要重新輸入密碼。
- 已存在的 CSR 只能下載，不在畫面上重新顯示 PEM（避免每次查看都寫一筆下載稽核）；剛建立時的 PEM 可以直接複製。
- 「免再驗證」只記在這個分頁：重新整理頁面或在另一個分頁下載時，畫面會再要求驗證一次。
- 含私鑰格式只在前端判斷有 `cert.key_download` 時顯示；前端與 API 的規則 A 相同，但 API 的結果才算數（WP-4 已知限制：能不能下載要實際呼叫才知道）。
- 補齊鏈的等待期間對話框不能點遮罩關閉，但可以按右上角關閉；關閉後請求仍會完成並寫稽核，結果不會再顯示（重新開啟會看到新的鏈）。

## M2 驗證與驗收（2026-12-06）

時間為台北時間。

### 驗證（`/verify-milestone`）

範圍：M2 開始前的 main `d3ceca7`（PR #17）到 `04057c6`（PR #27）。M2 已全部合併到 main，`origin/main...HEAD` 是空的，所以改用這個範圍。2026-12-06 00:20 在雲端工作環境執行，結果如下：

| 項目 | 結果 |
| --- | --- |
| 後端 | ruff、ruff format、mypy 通過；`pytest -m "not lab"` 869 項通過。目前沒有 `lab` 測試，所以沒有 `PytestUnknownMarkWarning`，但 marker 仍未登記 |
| 前端 | lint、typecheck、build 通過；測試 240 項通過 |
| Compose | `config -q` 通過 |
| 安全檢查 | 機密、tenant／site 過濾與跨租戶測試、成功與失敗都寫稽核、稽核／log／例外不含機密、api 不直接連外、沒有 jt-ipam 程式碼、未修改 design.md／CHANGELOG.md／docs/ui、按鈕符合 `pages.spec.ts`、Planned 標記正確、部署開關預設關閉：全部通過 |
| 對外連線只連實驗室設備 | **不適用**（專案負責人 2026-12-06 23:21 決定）：M2 唯一新增的對外連線是 worker 依憑證內的 AIA 網址抓取（M2-Q22 P2），沒有推送或寫入設備。實驗室網段到 M4 推送時再提供 |

PR #28 合併後的 main `ed77734`，與驗證時再跑的 PR #28 head（`2d1b552`，pytest 898 項通過）內容完全相同；前端與 deploy 自 `04057c6` 起沒有變動。

### 完成判準

| 判準 | 結果 |
| --- | --- |
| 用真實商用憑證的 PFX 匯入、下載，指紋一致（【指引v2 Step 5 M2】） | **通過**（2026-12-06 11:05，crx-dev，main `04057c6`，專案負責人執行）：TWCA 簽發的萬用字元憑證，原始 PFX 是舊式加密（RC2-40＋3DES、MAC SHA-1），含根 1 張、中繼 3 張（其中兩張是交互憑證）。畫面匯入後，明細頁的 SHA-256 指紋與原始檔相同。畫面下載的 PFX（3DES）比對 8 項全部通過：不需要 `-legacy` 就讀得出來、葉憑證指紋相同、私鑰相同、私鑰與葉成對、不含根、中繼 3 張 |
| 選做：商用憑證的 AIA 補齊 | 通過：另一張 TWCA 憑證只匯入葉憑證與私鑰，「補齊鏈」從 TWCA 的 AIA 網址補上中繼，並接到根 |

### 驗證期間的修正

- PKCS#12 的 BER 編碼：實際的 Let's Encrypt PFX 匯入被拒絕。專案負責人決定改為接受 BER，見 WP-2 的「PKCS#12 的 BER 編碼」。PR #28 於 2026-12-06 23:13 合併（main `ed77734`）。crx-dev 實測（23:20）：單元測試 76 項通過、BER 測試檔產生檢查 2 項通過，之前被拒絕的實際 PFX 匯入成功、指紋一致。

### 驗收

**專案負責人 2026-12-06 23:21 確認 M2 驗收通過。**

### 待處理（不影響 M2 驗收，另案處理）

- 憑證清單頁有兩顆主要按鈕（「搜尋」「匯入」），與 DS「一個畫面最多一顆」不一致；與使用者、客戶頁面的既有做法相同（WP-7b 已提出）。
- Valkey 連不上時，補齊鏈與 SSO 登入回 500，應為 503：`app/egress/client.py` 沒有接 `redis.exceptions.RedisError`（M2 之前就存在）。**M3 WP-1 已修正**，見「M3 WP-1：信任庫」。
- pytest 的 `lab` marker 尚未登記；第一個實驗室測試出現前要登記。**M3 WP-1 已登記**。
- 實驗室網段：M4 推送開始前由專案負責人提供。

## M3 檢測（2026-12-07）

時間為台北時間。專案負責人 2026-12-07 01:31 核准 M3 計畫（AUTH-M3：範圍、工作包拆分與流程）。M3 拆成 WP-1 信任庫、WP-2 TLS 探測、WP-3 規則引擎、WP-4 檢測 API、WP-5 更換政策、WP-6 畫面；每個 WP 開始前另外授權（AUTH-WP-n），合併後在 crx-dev 做本機同步測試。

### 前置決策

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| M3-Q01（Q-31）檢測在哪裡執行 | **W1**：M3 的檢測、OCSP／CRL、信任庫下載都由 worker 經 egress 佇列執行，api 不直接連外。`app/probe` 與檢查程式寫成程式庫，不依賴 API 路由與資料庫，M4 的 crx-agent 可以直接使用。模式 B／C 由誰檢測在 M5 決定 | 01:28 |
| M3-Q02（Q-04）信任庫平台 | **P1**：Microsoft、Apple、Chrome、Mozilla、Android 五個平台，不含 Java | 07:02 |
| M3-Q03 信任庫來源與更新 | **S1**：CCADB 各平台的 TLS 報表（CSV，含 PEM）與 AOSP `platform/external/conscrypt` 的 `apex/ca-certificates/files`；worker 每週自動更新，另可手動上傳（沒有網際網路的環境），每次內容有變就存一個版本 | 07:02 |
| M3-Q06 資料表欄位（WP-1 部分，D-5） | WP-1 計畫第 3 節的草案，隨 AUTH-WP-1 一起核准；實作時的差異見「M3 WP-1：信任庫」 | 07:32 |

CCADB 報表的欄位由專案負責人在 crx-dev 確認（07:06，雲端工作環境的 proxy 擋 CCADB）：四份都有 `SHA-256 Fingerprint`、`X.509 Certificate (PEM)` 與各平台的狀態欄（`Mozilla Status`、`Google Chrome Status`、`Apple Status`、`Microsoft Status`），以及各平台的限制欄。

## M3 WP-1：信任庫（2026-12-07）

範圍：M3 的第一個工作包。專案負責人 2026-12-07 07:32 授權（AUTH-WP-1，含資料表草案）。分支 `feat/m3-wp1-trust-store`，從 main `b675036` 開。

### 資料表（migration `0010`，M3-Q06）

信任庫全平台共用，不帶 `tenant_id`。

| 資料表 | 內容 |
| --- | --- |
| `trust_root` | 根憑證本體，同一張只存一份：`sha256`（DER 的 SHA-256，64 字元小寫 hex，唯一）、`der`、`subject`、`issuer`、`not_before`、`not_after` |
| `trust_store_version` | `platform`、`source`（`online`／`upload`）、`source_ref`（下載網址或 `upload`）、`content_sha256`、`root_count`（大於 0）、`skipped_count`、`invalid_count`、`is_active`、`created_by`（排程更新為 null）。每個平台只有一個生效版本（部分唯一索引 `uq_trust_store_version_active`） |
| `trust_store_entry` | 版本包含哪些根憑證：`version_id`（刪版本時一起刪）、`root_id`（根憑證有版本使用時不能刪）、`attrs`（來源的狀態欄與限制欄原樣保存，WP-3 才解讀）。(`version_id`, `root_id`) 唯一 |
| `trust_store_status` | 每個平台一列：`refresh_requested_at`、`last_checked_at`、`last_result`（`created`／`unchanged`／`failed`）、`last_error_code`（只存代碼，不存回應內容） |

與草案的差異【判讀】：

- 主鍵一律是 `uuidv7()` 的 `id`（專案慣例），草案中當主鍵的欄位（`trust_root.sha256`、`trust_store_status.platform`、`trust_store_entry` 的組合）改為唯一限制。
- 雜湊存成 hex 文字（有格式檢查），不是 bytea，與憑證庫的指紋欄位一致。
- 多了 `skipped_count`、`invalid_count`（略過與無效的列數）與 `refresh_requested_at`（畫面顯示「更新中」）。
- 上傳的 `source_ref` 一律記 `upload`，不記檔名（檔名是使用者輸入，不需要保存）。

### 來源解析（`app/truststore/sources.py`）

純函式，不連網路、不碰資料庫。

| 項目 | 做法 |
| --- | --- |
| CCADB 報表（Microsoft、Apple、Chrome、Mozilla） | CSV（UTF-8，可有 BOM）。檢查必要欄位；只有狀態欄為 `Included`（不分大小寫）的列算進版本，其他狀態只記略過筆數【判讀，計畫第 2 節請審閱的項目】。PEM 要能解析成 X.509，且 SHA-256 與報表的指紋欄一致 |
| `attrs` | 狀態欄、`CA Owner` 與各平台的限制欄：Mozilla `Distrust for TLS After Date`、`Mozilla Applied Constraints`；Chrome `sct_not_after_sec`、`permitted_dns_names`；Apple `Apple Applied Constraints`；Microsoft `Microsoft Not Before EKU List`、`Microsoft Not Before Date`、`Microsoft Disallow EKU List`、`Microsoft Disabled Date`、`Microsoft TLD Restriction`。每個值最多 2048 字元 |
| AOSP（Android） | gzip 的 tar 檔（gitiles `+archive` 下載的格式），或含 PEM 的文字檔（手動上傳）。tar 最多 2000 個成員、每個 256 KiB，只讀一般檔案 |
| 拒絕 | 格式不符 `truststore_format`、無法解析 `truststore_unparseable`、沒有可用的根 `truststore_empty`、超過大小 `truststore_too_large`、超過 1000 張 `truststore_too_many_roots`。無法使用的列（PEM 壞掉、指紋不符）超過一筆就整次拒絕（計畫「超過一筆」，`MAX_INVALID_ROWS = 1`） |
| 內容雜湊 | 去重、依指紋排序後的「指紋＋`attrs`」計算，與 CSV 的列順序、換行無關 |

### 匯入與版本（`app/truststore/store.py`）

- 內容雜湊與該平台**最新**版本相同：結果 `unchanged`，不產生版本，生效版本不變，只更新檢查時間。
- 不同：建立新版本並設為生效版本，結果 `created`。
- 切換版本：管理員可以把舊版本設為生效版本。之後的自動更新只要公布內容沒變，就維持管理員選的版本；內容有變時會建立新版本並改用新版本【判讀】。
- 失敗（下載或解析）：不產生版本，生效版本不變，`trust_store_status` 記錯誤代碼。

### 下載（worker，M3-Q01 W1）

| 項目 | 做法 |
| --- | --- |
| 誰下載 | worker 的一般佇列，job `truststore_refresh`（`app/truststore/refresh.py`，計畫寫在 `app/egress/jobs.py`，改放在信任庫模組），不重試 |
| 網址 | 只來自程式內的固定清單 `SOURCE_URLS`（CCADB 四份報表、AOSP 的 tar 檔）；佇列與 API 只帶平台名稱 |
| 連線 | 沿用 `app.egress.aia.fetch`：位址防護（M2-Q22 P2）、連到檢查過的位址、轉址每一跳重新檢查、不使用 proxy |
| 上限 | 大小上限為系統設定 `truststore_max_bytes`；下載逾時 60 秒；整個工作 150 秒 |
| 資料庫 | 連線與解析時不持有資料庫 session |
| 錯誤代碼 | 下載錯誤沿用 AIA 的代碼，前綴改為 `truststore_`（例如 `truststore_http_error`）；位址與連線錯誤維持 `egress_not_allowed`、`egress_unreachable`、`egress_timeout` |

Android 的下載網址（gitiles `+archive/refs/heads/main/apex/ca-certificates/files.tar.gz`）在雲端工作環境無法連線確認，由 crx-dev 的本機同步測試與 `lab` 測試驗證。

### 排程（`app/scheduler.py`）

- scheduler 每天 03:00（台北，19:00 UTC）把五個平台各排一次更新。
- worker 在下列情況略過排程更新（不寫稽核）：系統設定 `truststore_auto_update` 關閉；或該平台上次成功檢查不到 6 天。
- 效果是每週更新一次，新安裝的系統一天內就會有資料【判讀：計畫寫「每週排一次」，改成每天檢查、6 天內略過，避免新安裝要等一週】。
- 管理員按「立即更新」不受這兩個條件限制。

### 系統設定

| 設定 | 預設 | 範圍 |
| --- | --- | --- |
| `truststore_auto_update` | 開 | — |
| `truststore_max_bytes` | 8 MiB | 1～16 MiB |

與計畫的差異【判讀】：計畫寫預設 32 MiB、範圍 1～64 MiB。實際報表都在 1～3 MiB 之間，解析時整份放在記憶體，所以改小。手動上傳另有 7 MiB 上限，因為上傳是 base64 放在 JSON 裡，nginx 的請求上限是 10 MiB。

### API（`app/api/routes/trust_stores.py`）

| 路徑 | 權限 | 說明 |
| --- | --- | --- |
| `GET /api/trust-stores` | 任何範圍的 `cert.read`（客戶帳號可看） | 各平台的生效版本、版本數、下載網址、最近檢查結果、是否更新中；`can_manage` 告訴畫面是否顯示管理按鈕 |
| `GET /api/trust-stores/{platform}/versions` | 同上 | 版本清單（建立者顯示帳號名稱） |
| `GET /api/trust-stores/{platform}/versions/{id}/roots` | 同上 | 根憑證清單；版本不屬於該平台回 404 |
| `POST /api/trust-stores/{platform}/refresh` | 平台範圍的 `settings.manage` | 排進 worker，回 202；佇列無法使用回 503 `egress_unavailable` |
| `POST /api/trust-stores/{platform}/upload` | 同上 | body 是 base64 的檔案內容；沿用 M2 的解析隔離（子程序、資源上限），忙碌時 503 `import_busy` |
| `POST /api/trust-stores/{platform}/versions/{id}/activate` | 同上 | 切換生效版本 |

「更新中」：要求時間晚於最近檢查時間，且不超過一小時（佇列中的工作一小時後過期）。

### 稽核

| 動作 | 寫入時機 | `details` |
| --- | --- | --- |
| `truststore.refresh` | 管理員要求立即更新（含權限不足、佇列無法使用） | `platform` |
| `truststore.update` | worker 每次下載（成功、沒變、失敗都寫；排程略過不寫）。執行者是要求的管理員，排程為 `system`；與 `truststore.refresh` 用同一個追蹤編號 | `platform`、`source`、`result`、`version_id`、`root_count`、`skipped_count`、`invalid_count`；失敗時原因只寫代碼 |
| `truststore.upload` | 手動上傳 | 同上 |
| `truststore.activate` | 切換版本 | `platform`、`version_id`、`previous_version_id` |

檢視是一般讀取，不寫稽核（M1a「讀取不稽核」）。稽核 Log 頁的類別多了「信任庫」。

### 畫面

- 側欄新增「信任庫」，放在「系統設定」之後，任何有 `cert.read` 的帳號都看得到【判讀：計畫寫「系統設定下」，但系統設定頁只有系統管理員能進，客戶帳號也要能看信任庫，所以放在頂層】。
- 列表（`/admin/trust-stores`）：各平台一列；更新中時每 3 秒重新讀取。系統管理員有列內「立即更新」。
- 明細（`/admin/trust-stores/:platform`）：下載網址、最近一次更新、版本清單（「檢視根憑證」「設為使用中」，切換前確認）、根憑證清單（主體、到期日、平台限制、指紋）。系統管理員另有「立即更新」（主要按鈕）與上傳。
- 系統設定頁新增「自動更新信任庫」開關；`truststore_max_bytes` 只能經 API 修改，畫面不顯示。
- 表格 key：`trust_stores`、`trust_store_versions`、`trust_roots`。

### M2 遺留項目

- Valkey 連不上時回 503：`app/egress/client.py` 把 `redis.exceptions.RedisError` 一起視為佇列無法使用，補齊鏈、SSO 登入與信任庫更新都回 503 `egress_unavailable`，附測試。
- pytest 的 `lab` marker 已在 `pyproject.toml` 登記。第一個 `lab` 測試是 `tests/test_truststore_lab.py`（實際下載五個平台），只在專案負責人要求時執行：`uv run pytest -m lab tests/test_truststore_lab.py -s`。

### 授權與來源標示

CCADB 的報表以 CDLA-Permissive-2.0 授權，要求標示來源；README 的「信任庫」一節已標示。repo 不附任何信任庫資料快照。

### 已知限制

- 只保存平台公布的限制（`attrs`），還不套用；「某日後不信任」等判斷在 WP-3。
- 舊版本與不再使用的根憑證不會自動刪除；資料量小（每個版本最多 1000 筆關聯），之後需要時再加清理。
- 排程更新在 worker 忙碌或 Valkey 無法使用時沒有補排，等隔天再排。
- 有幾張平台信任的根憑證序號是 0 或負數（RFC 5280 不允許）。目前的 cryptography 50.0.2 只發 `CryptographyDeprecationWarning`，之後的版本會拒絕讀取；屆時這些列會變成無效，同一份清單超過一張就整次拒絕（生效版本不變）。專案負責人 2026-12-07 09:31 決定（AUTH-WP-2 第 5 節）**不改規則**：這些根仍被平台信任，略過會讓 WP-3 誤判，而且驗證中繼簽章需要它們的公鑰。升級 cryptography 前先跑信任庫的 `lab` 測試（`pyproject.toml` 已加註解），真的要升級到會拒絕的版本時再另案處理。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #30，2026-12-07 08:56（main `bf85e34`） |
| 實測（2026-12-07 09:25，crx-dev，`crx-dev-m3-wp1-check.sh`） | 39 項全部通過。worker 連得到 CCADB 與 AOSP；五個平台更新成功：Microsoft 181、Apple 117、Chrome 95、Mozilla 112、Android 149 張；再更新一次為 `unchanged`；上傳少一張的報表建立新版本（111 張）、壞檔 422 `truststore_format`、切回下載的版本；客戶帳號可看（`can_manage` 為 false）、更新與切換 403；稽核 `truststore.*` 成功與失敗都有紀錄 |
| `lab` 測試 | 5 項通過。五個平台的略過筆數都是 0：CCADB 各平台報表本來就只列 `Included` 的根，「只算 Included」不會漏掉；Android 的 gitiles 下載網址確認可用 |

## M3 WP-2：TLS 探測（2026-12-07）

範圍：M3 的第二個工作包。專案負責人 2026-12-07 09:31 授權（AUTH-WP-2，含第 5 節的序號處理）。分支 `feat/m3-wp2-tls-probe`，從 main `bf85e34` 開。時間為台北時間。

`app/probe` 是程式庫，不依賴 API、資料庫與佇列（M3-Q01 W1），M4 的 crx-agent 推送前後確認也用它（D2）。它**不驗證**伺服器憑證，只收集伺服器送出的東西；判斷是 WP-3 的工作。WP-2 沒有 API、不存結果、不寫稽核：檢測 API、結果儲存與稽核在 WP-4。

### 目標（`app/probe/target.py`，02 §5.1）

| 形式 | 說明 |
| --- | --- |
| `example.com`、`example.com:8443` | 預設 port 443 |
| `example.com@192.0.2.10[:port]`、`example.com@[2001:db8::1]:port` | 只連指定的位址，SNI 仍用網域 |
| `192.0.2.10[:port]`、`2001:db8::1`、`[2001:db8::1]:port` | 不送 SNI（TLS 不允許位址當 SNI） |

- 開頭的 `https://` 與網址路徑會略過，方便直接貼網址；其他協定拒絕。
- 國際化網域轉成 punycode（IDNA 2008、UTS #46，用已安裝的 `idna` 套件，不新增依賴）。
- 拒絕：萬用字元（WP-4 才展開）、底線、標籤格式錯誤、port 超出範圍、IPv6 zone、超過 300 字元。錯誤代碼 `probe_invalid_target`。

### 探測（`app/probe/tls.py`，02 §5.2 第 1～2 步）

| 步驟 | 做法 |
| --- | --- |
| 位址 | 解析 A／AAAA，最多連 8 個（其餘列在 `skipped_addresses`）；IPv4-mapped 視為同一個 IPv4。每個位址各自經呼叫端的位址檢查，worker 用 `aia.address_blocked`（同 M2-Q22 P2：擋 loopback、link-local／metadata、平台 Docker 網段、IPv4-mapped／NAT64 內嵌位址；私有網段允許）。被擋的位址不連線，記 `egress_not_allowed`，其他位址照常 |
| 握手 | 每個位址一次：TLS 1.0 起、OpenSSL 安全等級 0（舊設備也能檢測），不驗證憑證。記錄 `get_unverified_chain()` 的全部憑證（伺服器送出的順序，最多 20 張、每張 64 KiB，超過記 `chain_truncated`）、協商的版本與 cipher |
| HTTP | 同一條連線送 `GET /`（`Host` 為網域、不帶 cookie 或認證、不跟轉址），最多讀 64 KiB、5 秒；只保留狀態碼、`Server`、`Location` 的主機與路徑（不含查詢字串）、`<title>`（各最多 200 字）。不是 HTTP 的服務記 `http: null`，不算錯誤 |
| 版本 | 每個位址對 TLS 1.0、1.1、1.2、1.3 各握手一次：`supported`／`unsupported`／`unknown`（本機 OpenSSL 無法提供該版本，或逾時） |
| 時間 | 連線逾時 `CRX_EGRESS_TIMEOUT_SECONDS`、握手 10 秒、HTTP 5 秒；整個探測 60 秒，超過時沒完成的位址記 `egress_timeout`、版本記 `unknown`；同時最多 8 條連線 |
| 連線 | 直連檢查過的位址，不走 proxy |

每個位址的結果：`ok`、`egress_not_allowed`、`egress_unreachable`、`egress_timeout`、`probe_handshake_failed`（附 OpenSSL 的原因，例如 `wrong_version_number`）、`probe_no_certificate`。名稱解析不到時整體 `error` 為 `egress_unreachable`。結果只含公開資訊，錯誤只記代碼。

### worker 與佇列

- job `probe_run`（一般佇列，不重試）：佇列只帶目標字串，worker 重新解析並套用位址檢查；不碰資料庫。arq 在 65 秒強制停止，API 最多等 70 秒（`EgressClient.probe()`）。佇列無法使用記 `egress_unavailable`、等待逾時記 `egress_timeout`（代碼與鏈補齊相同；HTTP 狀態碼由 WP-4 的 API 決定）。
- WP-4 才會有呼叫它的 API；WP-2 只提供用戶端方法與測試。

### CI 排除 `lab` 測試

CI（`.github/workflows/ci.yml`）原本執行 `uv run pytest`，沒有排除 `lab`，所以 WP-1 的信任庫 `lab` 測試在 CI 上實際連了 CCADB 與 AOSP（剛好通過）。WP-2 的 PR #31 在 CI 上探測 gis.moa.gov.tw 時逾時（GitHub 的執行環境連不到），因此發現。依 CLAUDE.md「實驗室測試只在使用者明確要求時手動執行」，CI 改為 `uv run pytest -m "not lab"`。

### 與計畫的差異【判讀】

- 計畫寫「握手失敗時記 TLS alert」，實作記的是 OpenSSL 的原因字串（含 alert 名稱，例如 `tlsv1_alert_protocol_version`），因為 Python 只提供這個。
- asyncio 的握手逾時會變成「連線中斷」，看起來像伺服器拒絕；改用自己的逾時，逾時一律記 `egress_timeout`。

### 已知限制

- 不支援 STARTTLS（SMTP、LDAP 等），只做直接 TLS。
- 不支援 SSLv3 以下；TLS 1.0／1.1 是否能探測取決於執行環境的 OpenSSL（目前 3.5，安全等級 0 時可以）。
- 不經企業 HTTP Proxy：經 proxy 看不到每個 IP。只能經 proxy 對外的環境無法檢測外部站台。
- HTTP 只看 `GET /` 的第一個回應，不跟轉址；伺服器類型推測規則在 WP-3。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #31，2026-12-07 10:02（main `63d6496`）。CI 第一次失敗是因為跑了 `lab` 測試，修正見上方「CI 排除 `lab` 測試」 |
| 實測（2026-12-07 10:06，crx-dev，`crx-dev-m3-wp2-check.sh`） | 11 項中 10 項通過。worker 探測 gis.moa.gov.tw 收到 5 張（伺服器憑證 → TWCA SSL CA → CYBER Root G3 → CYBER Root → Global Root）、www.twca.com.tw 6 張，兩者都只支援 TLS 1.2、1.3；www.google.com 正常 |
| 未通過的 1 項 | api 容器連得到外網（gis.moa.gov.tw:443）。原因是 crx_ingress 不是 internal 網路，M0 起就是如此，不是 WP-2 造成的。專案負責人 2026-12-07 選擇另開小 PR 在 WP-3 前修正，見「M3 網路隔離：api 不連外」 |
| `lab` 測試 | 3 項通過 |
| IPv6 位址 | 網域有 AAAA 時，IPv6 位址記 `egress_unreachable`：Docker 網路沒有開 IPv6，worker 沒有 IPv6 路由。屬於執行環境限制，不是站台問題；WP-4 顯示結果時要標明這一點 |

## M3 網路隔離：api 不連外（2026-12-07）

範圍：M3 WP-2 的 crx-dev 實測發現 api 容器連得到外網，違反設計「只有 worker 在 crx_egress 上對外連線」（見上方「M3 WP-2：TLS 探測」的合併與實測，以及 M2 的 OIDC 代連）。專案負責人 2026-12-07 選擇在 WP-3 前另開小 PR 修正。分支 `feat/m3-network-isolation`，從 main `63d6496` 開。

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| crx_ingress 改 internal | `internal: true`：上面的 nginx 與 api 都沒有對外路由 | api 只在 crx_ingress 與 crx_internal 上；兩者都是 internal 後，api 連不到外網，對外連線只能交給 worker |
| nginx 另加 crx_edge | 新網路 `crx_edge`（`CRX_EDGE_SUBNET`，預設 10.77.77.128/27，從原本保留的 10.77.77.128/25 切出），只有 nginx 在上面 | Docker 不會從 internal 網路開 port，nginx 需要一個非 internal 的網路；只放 nginx，其他容器不會因此得到對外路由 |
| 網段 | 與其他網段一樣在 Compose 以 `${CRX_EDGE_SUBNET:?}` 設為必填，預設值只寫在 `deploy/.env.example`；保留範圍改為 10.77.77.160/27 起 | 遵守「網段不寫死在程式裡，一律讀 .env」；`CRX_DOCKER_NETWORK`（整個 /24）已涵蓋 crx_edge，worker 對外連線的位址檢查不用改 |
| 信任的轉發來源 | 不變：api 只信任 `CRX_NGINX_IP` | 本機實驗中主機仍可經 internal 網路的 bridge 直連 api，所以仍不能信任整個 crx_ingress 網段 |

### 實驗（2026-12-07，雲端開發容器，Docker 29.9、Compose 5.7）

用與正式設定相同結構的測試 Compose（一個 internal 網路 + 一個只給「nginx 角色」的一般網路，對 127.0.0.1 開 port）確認：

- 只在 internal 網路上的容器沒有預設路由，連外得到 `Network is unreachable`。
- 「nginx 角色」容器的預設路由走一般網路的閘道，對 127.0.0.1 開的 port 可從主機連線，也能經 internal 網路連到後端容器。
- 主機仍可直連 internal 網路上的容器位址（見上表「信任的轉發來源」）。

### 升級注意

已存在的 Docker 網路不會因 Compose 檔改變而變成 internal，也不會自動多出 crx_edge。升級時：

1. 在 `deploy/.env` 加上 `CRX_EDGE_SUBNET`（不可與其他網段重疊）；缺少時 Compose 會直接報錯。
2. `docker compose -f deploy/docker-compose.yml down`（**不加 `-v`**，資料保留），再 `up -d`，讓 Docker 重建網路。

### 已知限制

- nginx 本身在 crx_edge 上仍可連外（Docker 開 port 需要非 internal 網路）。nginx 不需要對外連線；若要再收緊，需在主機防火牆（crx-docker）處理，不在本 PR 範圍。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #32，2026-12-07 10:44（main `68f7c9c`） |
| 實測（2026-12-07 10:57，crx-dev，`crx-dev-m3-netfix-check.sh`） | 11 項全部通過：crx_ingress、crx_internal 是 internal；crx_edge 只有 nginx、crx_egress 只有 worker；`https://127.0.0.1:8443/health` 與前端頁面 200；api 沒有預設路由、連不到 gis.moa.gov.tw:443；worker 探測 gis.moa.gov.tw 取得 5 張的鏈；經 nginx 的登入失敗稽核紀錄來源 IP 為 10.77.77.129（crx_edge 閘道），偽造的 `X-Real-IP` 被忽略 |

## M3 WP-3a：規則引擎（離線判斷）（2026-12-07）

範圍：M3 第三個工作包的前半。專案負責人 2026-12-07 11:00 核准 WP-3 計畫（AUTH-WP-3，含第 11 節全部建議：拆 3a／3b、模組名稱 `app/checker`、M3-Q11～Q14）。分支 `feat/m3-wp3a-checker`，從 main `68f7c9c` 開。時間為台北時間。

`app/checker` 是程式庫，不依賴 API、資料庫與佇列（M3-Q01 W1、D3）：輸入 TLS 探測的結果（或檔案中的憑證）、各平台使用中的信任庫、時間、到期警告天數，輸出 JSON 可序列化的報告（`InspectionReport`）。WP-3a 不連網路：AIA 補中繼與廢止查詢在 WP-3b；檢測 API、結果儲存與稽核在 WP-4。worker 讀信任庫用 `app/truststore/anchors.py`（使用中的版本，依版本 id 快取解析後的根憑證）。

### 決定

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| M3-Q11 名稱比對 | 只比 SAN，**不退回 CN**；沒有 SAN 時，線上檢測為錯誤、檔案檢測（沒有主機名稱）為警告 | 11:00 |
| M3-Q12 各平台建鏈 | 自己建鏈（擴充 M2 `app/certs/chain.py` 的 `Links`），列出每個平台實際走的路徑與逐張的失敗原因；測試以 cryptography `x509.verification.PolicyBuilder` 當對照組，一般情況兩者結果必須一致 | 11:00 |
| M3-Q13 平台限制 | 依計畫第 4 節的表解讀 `trust_store_entry.attrs`；Chrome 以葉的 notBefore 近似 SCT 時間；Apple、Mozilla 的自由文字限制只顯示不套用 | 11:00 |
| M3-Q14 廢止查詢 | 葉與中繼；OCSP 優先、CRL 備援；廢止為錯誤、無法確認為警告；CRL 上限 10 MiB（WP-3b 實作） | 11:00 |

### 規則與等級（02 §5.3）

| 規則 | 代碼 | 等級 |
| --- | --- | --- |
| 主機名稱不符合 SAN（RFC 6125：萬用字元只能是最左邊一整個標籤、只配一層、不配裸網域，不接受部分萬用字元與 `*.com`；IP 目標只比 IP SAN） | `hostname_mismatch` | 錯誤 |
| 葉沒有 SAN | `no_san` | 錯誤（檔案檢測為警告） |
| 已過期／尚未生效／即將到期（葉與中繼；伺服器送出的根過期只是警告；平台信任庫的根不檢查） | `expired`／`not_yet_valid`／`expiring_soon` | 錯誤／錯誤／警告 |
| RSA < 2048、不支援的金鑰、SHA-1／MD5 簽章（根自己的簽章不看） | 沿用 M2 代碼 | 錯誤 |
| 葉的 EKU 不含 serverAuth | `leaf_not_server_auth` | 錯誤 |
| 鏈接不到根 | `missing_intermediate` | 錯誤 |
| 送出的中繼名稱相符但不是簽發的那一張（例如舊版中繼） | `wrong_issuer` | 錯誤 |
| 名稱與金鑰識別碼相符但簽章不對 | `signature_invalid` | 錯誤 |
| 葉不在第一張，或鏈上的憑證順序不對 | `order_wrong` | 警告 |
| 送出不在任何路徑上的憑證（含重複送同一張） | `extra_certificate` | 警告 |
| 送出自簽根 | `root_sent` | 資訊 |
| 送出交互憑證（從葉往上的另一條路徑，不是應有鏈） | `cross_certificate` | 資訊 |
| 某平台不信任 | `platform_untrusted` | 錯誤 |
| 同一網域各位址送出的葉不同 | `leaf_differs` | 警告 |
| 位址握手失敗、沒有憑證 | 探測結果代碼 | 錯誤 |
| 位址沒有檢測到（連不到、逾時、被位址防護擋下；例如 Docker 網路沒有 IPv6） | 探測結果代碼 | 警告 |
| 沒有任何位址檢測到 | `no_address_checked` | 錯誤 |
| 檔案檢測：私鑰與葉不成對（私鑰只在 api 的解析子程序比對，結果才進入檢測） | `private_key_mismatch` | 錯誤 |

結論：有錯誤為紅、只有警告為黃、其餘為綠。

### 應有鏈與送出的鏈

- 應有鏈用 M2 的離線鏈建構（C1：先選接到自簽根的路徑、再選最短…），候選是送出的憑證、補到的中繼（3b）與「名稱可能是簽發者」的平台根憑證。每張送出的憑證標「目前位置 → 應在位置」與角色：葉、中繼、交互、根、多餘。
- 交互憑證：送出的憑證不在應有鏈上，但能從應有鏈往上接（名稱相符且簽章驗得過），角色為「交互」而不是「多餘」。

### 各平台建鏈

- 每個平台各自建鏈，候選是送出的憑證（與 3b 補到的中繼）加上該平台使用中版本的根。與平台的根**主體與公鑰相同**的憑證就是那個根，路徑到此為止（伺服器送的舊交互版本也算接上）。
- 路徑上檢查：葉與中繼的效期；中繼是 CA、有 Key Usage 時含 keyCertSign、pathLenConstraint、有 EKU 時含 serverAuth；SHA-1／MD5；中繼與根的名稱限制（只看 DNS 名稱與 IP）；平台公布的限制（M3-Q13）。簽章無法驗證（SHA-1）的連結仍接上，但記 `signature_unverifiable`。
- 多條路徑時任一條通過即信任，顯示最短、最早到期最晚的那條；都不通過時顯示原因最少的那條。沒有路徑接到平台的根：`no_trusted_root`；接到不在信任庫的自簽根：`untrusted_root`。
- 平台限制的日期【判讀】：「某日之後」以該日 24:00（UTC）為界，葉的 notBefore 在那之後才算；Microsoft 停用日從該日 00:00 起生效；Microsoft 的 Not Before Date 只在 EKU List 空白或含 Server Authentication 時套用。日期格式容許 `2026.04.15`、`2026-04-15`、`2026 Apr 15` 等；讀不懂的值列在 `unparsed`、不套用（crx-dev 實測時列出實際格式）。
- 平台還沒有使用中的信任庫版本：該平台「未檢測」，不算失敗。

### 伺服器類型推測

依 `Server`、頁面標題、轉址路徑的固定規則：FortiGate（含 SSL VPN 登入頁）、FortiWeb、FortiADC、FortiAnalyzer、FortiClient EMS、Palo Alto（GlobalProtect、管理介面）、Aruba、ClearPass、Proxmox VE、F5 BIG-IP、Citrix NetScaler、IIS、nginx、Apache；其他為 `unknown`。處理步驟文字在 WP-6。

### 與計畫的差異【判讀】

- 計畫沒有列「送錯中繼」：實作時發現名稱相同、金鑰不同的中繼（例如伺服器還裝著舊版中繼）在 M2 的規則下只會被當成「多餘」，看不出原因，所以加了 `wrong_issuer`（錯誤）。
- 位址沒有檢測到（連不到、逾時）算警告而非錯誤：Docker 網路沒有 IPv6 時，有 AAAA 的站台每次都會連不到 IPv6 位址，算錯誤會讓幾乎所有雙協定站台變紅。

### 測試

`tests/test_checker.py`（本機產生的測試 PKI，不連外、不碰資料庫）：主機名稱與萬用字元、IP SAN、CN 不採用、正常鏈、順序錯、缺中繼、多餘與重複、送根、送錯中繼、交互憑證在各平台走不同路徑、效期、葉 EKU、中繼問題（過期、非 CA、無 keyCertSign、EKU、名稱限制、pathLen）、未知與私有根、三個平台的限制欄位、日期格式、與 cryptography 驗證器對照 8 種情況、多位址葉不同與連不到、檔案檢測的私鑰結果、伺服器類型。`tests/test_checker_anchors.py`：資料庫中使用中的版本轉成檢測輸入（含快取與平台限制）。

### 已知限制

- Chrome 的 SCT 時間以 notBefore 近似；Apple、Mozilla 的自由文字限制不套用。
- 名稱限制只看 DNS 名稱與 IP，不看 Directory Name 等其他型態。
- 不檢查憑證透明度（CT／SCT）、OCSP Must-Staple。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #33，2026-12-07 11:23（main `a453d79`） |
| 實測（2026-12-07 11:32，crx-dev，`crx-dev-m3-wp3a-check.sh`） | 11 項中 9 項通過：gis.moa.gov.tw、www.twca.com.tw 五個平台都信任（Apple 經交互憑證接到 Global Root，路徑 5 張）；badssl.com 的 expired、wrong.host、self-signed、incomplete-chain 都判斷正確。未通過 2 項：(1) CCADB 的日期是「月/日/年」（Mozilla 的 Distrust for TLS After Date、Microsoft 的 Not Before Date），WP-3a 讀不懂、沒有套用，WP-3b 修正（見下一節）；(2) badssl.com 與 untrusted-root.badssl.com 握手失敗（`probe_handshake_failed`），雲端環境沒有這些網域的 DNS、無法重現，原因待 crx-dev 的 openssl 結果確認，不在 WP-3b 修改 |

## M3 WP-3b：廢止查詢與 worker 檢測工作（2026-12-07）

範圍：M3 第三個工作包的後半，同一份授權（AUTH-WP-3，2026-12-07 11:00）。分支 `feat/m3-wp3b-revocation`，從 main `a453d79` 開。時間為台北時間。

### WP-3a 實測後的修正

- CCADB 日期格式加上「月/日/年」（`4/15/2026`、`04/15/2026`），放在第一順位；Mozilla 的 Distrust for TLS After Date 與 Microsoft 的 Not Before Date 現在會套用。
- Microsoft 的「CA Owner」不是限制，不再列在平台限制欄。
- 序號為 0 或負數的平台根憑證（M3 WP-1 已知限制）讀入時不再印出 cryptography 的棄用警告；憑證照常使用。

### 廢止查詢（M3-Q14）

- **對象**：應有鏈上的葉與每張中繼（簽發者是鏈上的下一張）；自簽的根、自簽的葉不查。鏈接不到根時，最上面那張沒有簽發者，結果為「無法確認」（`revocation_issuer_missing`）。
- **順序**：先 OCSP（憑證 AIA 的 OCSP 網址，最多 2 個）；沒有網址、下載失敗或回答 unknown 時改查 CRL（CRL Distribution Points，最多 2 個）。都沒有結果時為「無法確認」，原因取 OCSP 的（OCSP 有回答時）或最後一個失敗原因。
- **OCSP**（RFC 6960／RFC 5019）：CertID 用 SHA-1（識別碼，不是簽章；回應器普遍只認這個）；整個 GET 網址不超過 255 字元時用 GET，否則 POST（`application/ocsp-request`）；不帶 nonce。回應必須是 successful、對應到這張憑證（序號、簽發者名稱與金鑰雜湊）、由簽發者本身或簽發者簽發且有 OCSP Signing EKU、目前有效的回應器憑證簽章；時間：thisUpdate 不在未來、nextUpdate 不在過去（各容許 5 分鐘誤差），沒有 nextUpdate 時 thisUpdate 不超過 7 天。
- **CRL**（RFC 5280）：DER 或 PEM；簽發者名稱等於憑證的簽發者、以簽發者的金鑰驗證簽章、nextUpdate 不在過去。不使用 Delta CRL 與間接 CRL。同一次檢測中同一個 CRL 網址只下載一次。
- **等級**：廢止（`revoked`，細節含原因與廢止時間）為錯誤；無法確認（`revocation_unknown`，細節含原因代碼）為警告。
- **原因代碼**：`revocation_no_url`、`revocation_issuer_missing`、`ocsp_unparseable`、`ocsp_not_successful`、`ocsp_wrong_certificate`、`ocsp_bad_signature`、`ocsp_stale`、`ocsp_unknown`、`crl_unparseable`、`crl_wrong_issuer`、`crl_bad_signature`、`crl_stale`；下載失敗：`revocation_http_error`、`revocation_too_large`、`revocation_unsupported_scheme`、位址防護與連線的代碼（`egress_not_allowed` 等）、`egress_timeout`、`revocation_budget_exhausted`。

### 下載與上限

- 只在 worker 下載（M3-Q01 W1），與 AIA 共用 `app/egress/aia.fetch` 的位址防護（拒絕 loopback、metadata、平台 Docker 網段；只接受 http、https；不經 proxy；轉址也檢查）。`fetch` 為此加上 POST（OCSP 用）。
- 一次檢測最多下載 6 次、總共 20 秒；OCSP 回應上限 64 KiB；CRL 上限 10 MiB、單次 15 秒。超過次數的憑證為「無法確認」（`revocation_budget_exhausted`），超過時間的為 `egress_timeout`。

### worker 檢測工作 `inspect_run`

- 佇列只帶目標文字與到期警告天數（`{"target", "expiring_within_days"}`，不接受其他欄位，天數 1～365 或不給）；worker 自己重新解析目標，每條連線都經位址防護。
- 步驟：TLS 探測（WP-2）→ 讀各平台使用中的信任庫（`app/truststore/anchors.py`）→ 規則引擎判斷 → 有 `missing_intermediate` 的位址以 AIA 補中繼（每張不同的最上層憑證下載一次）後重新判斷 → 廢止查詢 → 加上廢止的結果與結論。
- 期限：整個工作 120 秒（探測 + AIA + 廢止 + 10 秒判斷），arq 的 job timeout 125 秒，api 端等待 130 秒，不重試（`max_tries=1`）。
- 只讀信任庫、不寫任何資料；結果儲存、權限與稽核在 WP-4 的檢測 API。佇列用戶端：`ArqEgressClient.inspect()`；測試用 `InlineEgressClient.inspect()`。

### 測試

`tests/test_revocation.py`（本機產生的 PKI、OCSP 回應與 CRL，respx 代替網路）：OCSP 正常／廢止（原因與時間）／unknown、委任回應器有無 OCSP Signing EKU、他人簽章、過期與未來時間、沒有 nextUpdate 太舊、別張憑證的回應、unsuccessful、亂碼；CRL 正常／廢止／PEM／簽章不符／過期／簽發者不符／亂碼；GET 與 POST；下載：葉走 OCSP、中繼走 CRL、OCSP 失敗改 CRL、unknown 保留 OCSP 原因、沒有網址與沒有簽發者、CRL 共用一次下載、CRL 太大、次數上限、位址防護擋下 metadata 位址。`tests/test_inspection_job.py`（資料庫中的 Mozilla 信任庫）：只送葉時經 AIA 補中繼得到 `intermediate_not_sent`、Mozilla 信任、葉與中繼廢止查詢正常；葉被廢止為錯誤；佇列用戶端與佇列不通；錯誤的工作內容；worker 註冊 `inspect_run`。`tests/test_checker.py` 加上月/日/年日期與 CA Owner。

### 已知限制

- 不帶 OCSP nonce，不檢查 OCSP Must-Staple 與伺服器 stapling 的回應。
- 不使用 Delta CRL、間接 CRL；CRL 超過 10 MiB 時為「無法確認」。
- 廢止查詢用檢測當時的時間，不支援指定時間點。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #34，2026-12-07 12:16（main `53759a8`） |
| 實測（2026-12-07 12:28，crx-dev，`crx-dev-m3-wp3b-check.sh`） | 10 項全部通過：單元測試 80 項；經佇列由 worker 檢測 gis.moa.gov.tw（5/5 平台信任）與 www.twca.com.tw（兩個 IPv4 位址 10/10 平台信任，IPv6 連不到為警告），葉與中繼的 OCSP 都是 good；revoked.badssl.com 經 CRL 判為廢止（key_compromise）；incomplete-chain.badssl.com 經 AIA 補上中繼後改判 `intermediate_not_sent`；Mozilla 與 Microsoft 的日期欄位全部讀得懂（月/日/年） |

## M3 探測：握手被重置時重試一次（2026-12-07）

範圍：M3 WP-2 TLS 探測的修正。專案負責人 2026-12-07 12:32 選定「重試一次並記下重置，單獨一個小 PR，在 WP-4 之前」。分支 `feat/m3-probe-reset-retry`，從 main `53759a8` 開。時間為台北時間。

### 原因

WP-3a 實測時 badssl.com 與 untrusted-root.badssl.com 握手失敗（`probe_handshake_failed`，沒有 TLS alert）。crx-dev 診斷（12:32，`crx-dev-badssl-diag.sh`）：主機上的 openssl 與 worker 都會偶發被對方重置連線，同一個站台這次成功、下次被重置；預設連法 12 次中 3 次被重置，只用 TLS 1.2 的 12 次都成功（樣本不足以斷定與 TLS 1.3 有關）。不是 OpenSSL 3.5 的後量子金鑰交換造成：worker 以預設連法連 badssl.com 也能成功。

### 決定

- 握手期間連線被重置或關閉（沒有 TLS alert）時，暫停 0.5 秒後對同一位址重試一次；仍被重置時結果為 `probe_handshake_failed`，`alert` 記 `connection_reset`（原本是空白）。
- 各 TLS 版本的支援判斷也一樣重試一次；兩次都被重置才算「不支援」（伺服器常以重置拒絕不要的舊版本）。
- 有 TLS alert 的失敗、連不到、逾時都不重試。重試在原本的位址期限內，不延長整個探測的期限。

### 測試

`tests/test_probe.py` 以本機的 TCP 前端在 ClientHello 後送出 RST：重置一次後重試成功、重置兩次為 `connection_reset`（且只連兩次、不做版本判斷）、每個版本判斷的第一次都被重置時仍判為支援。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #35，2026-12-07 13:26（main `4d9da74`） |
| 實測一（2026-12-07 13:38，crx-dev，`crx-dev-m3-reset-check.sh`，每站連 5 次） | 6 項中 3 項通過：badssl.com 與 untrusted-root.badssl.com 各 5 次都完成（重試有效）；revoked.badssl.com 5 次中 1 次 `egress_timeout`，後段的檢測逾時或握手失敗。對 badssl.com（單一 IP）連了約 75 次之後才開始失敗，推測是對方的連線限制 |
| 實測二（2026-12-07 13:42，等 5 分鐘後，`CRX_TRIES=1` 每站一次） | 6 項中 5 項通過；未通過的是 badssl.com 兩次都被重置，正確記為 `connection_reset`。同時間主機上的 openssl 連 badssl.com 3 次中 2 次被重置（errno 104），確認是對方的問題 |

結論：重試照設計運作，不再增加重試次數。badssl.com 不適合連續測試；之後的實測腳本每個站台只測一次。

## M3 WP-4a：檢測 API（線上檢測）（2026-12-07）

範圍：M3 第四個工作包的前半。計畫 `WP-4-Plan.md`，專案負責人 2026-12-07 14:44 核准（AUTH-WP-4，第 5 節的建議全部照用）。分支 `feat/m3-wp4a-inspection-api`，從 main `4d9da74` 開。檔案檢測與版本檢測在 WP-4b（`feat/m3-wp4b-file-version`），畫面在 WP-6。時間為台北時間。

### 決定

| 編號 | 決定 |
| --- | --- |
| M3-Q04 | 客戶帳號只能檢測自己看得到的憑證庫憑證（任何版本）SAN 涵蓋的主機名稱，萬用字元 SAN 照 RFC 6125 只比對最左邊一層；IP 目標只限 IP SAN 有列的；不能用 `domain@ip`（2026-12-07 23:17 修改為可以，見「M3 WP-6b」）。指定了 Site 時，只算連結到該 Site 的憑證與未連結任何 Site（共用）的憑證。平台範圍（系統管理員）不受限，但 worker 的位址防護照擋 |
| M3-Q05 | 新增權限 `inspect.run`（系統管理員、客戶管理員、Site 管理員、操作員）與 `inspect.read`（以上加唯讀）；稽核員兩者都沒有。範圍照一般規則：客戶層級看全客戶，Site 層級只看自己 Site 的結果 |
| M3-Q06 | 結果存在新資料表 `probe_result`（migration `0011`） |
| M3-Q10 | M3 不自動刪除，也不提供刪除 API；保留期限留 M7 |
| M3-Q15 | 系統管理員可指定客戶（與 Site）；不指定時為平台層級（`tenant_id` NULL），只有平台範圍看得到 |
| M3-Q17 | 非同步：API 檢查權限與範圍、每個目標寫一筆 `queued`、提交後才把 id 放進佇列；worker 寫回報告。呼叫端輪詢 |
| M3-Q18 | 一次最多 20 行輸入、展開後最多 50 個目標、每個帳號未完成的檢測最多 50 筆；萬用字元預設子網域 `www, mail, vpn, webmail, portal, remote, sslvpn, api`，系統設定 `inspection_wildcard_subdomains`，最多 30 個 |

### 資料表 `probe_result`

- 欄位：`tenant_id`（NULL = 平台層級）、`site_id`（與 `tenant_id` 組合外鍵，必須屬於同一客戶）、`batch_id`（同一次送出的目標）、`kind`（`online`／`file`／`version`）、`target`（正規化後的目標文字）、`certificate_id`／`version_id`／`input_der`／`key_pair_result`（WP-4b 用）、`status`（`queued`／`running`／`done`／`failed`）、`verdict`（`ok`／`warning`／`error`）、`error_code`、`report`（檢測報告 JSON）、`created_by`、`created_at`／`started_at`／`finished_at`。
- CHECK 約束：有 Site 就要有客戶；只有線上檢測有 `target`、只有版本檢測有 `version_id`、只有檔案檢測有 `input_der`；`done` 一定有報告、`failed` 一定有錯誤代碼。客戶或 Site 刪除時結果一起刪除（CASCADE）；建立者刪除時保留結果（`created_by` 設 NULL）。
- 結果不含私鑰；`input_der` 只放公開的憑證。

### API（`/api/inspections`）

| 方法與路徑 | 權限 | 說明 |
| --- | --- | --- |
| `GET /options` | `inspect.run` | 萬用字元子網域與各項上限（給畫面用） |
| `POST /online` | `inspect.run` | `{"targets": [...], "tenant_id"?, "site_id"?}`；回 202 與這一批的各筆結果（`batch_id`、`items`） |
| `GET ""` | `inspect.read` | 列表；可依 `batch_id`、`tenant_id`、`site_id`、`kind`、`verdict`、`status`、`created_after`／`created_before` 篩選，`limit`（最多 200）／`offset` |
| `GET /{id}` | `inspect.read` | 單筆與完整報告 |
| `GET /{id}/fullchain?ip=` | `inspect.read` | 應有鏈的葉與中繼（不含根）PEM，即伺服器應送出的內容；不給 `ip` 時取第一個有鏈的位址 |

- **輸入**：每行一個目標，格式同 TLS 探測（`host`、`host:port`、`host@ip`、IP）；空白行略過。`*.example.com` 展開成各預設子網域；`*.com`、`*.IP`、含 `@` 的萬用字元不接受。重複目標只留第一個。
- **歸屬**：客戶層級的帳號只有一個客戶時自動帶入；只有 Site 層級指派的帳號只有一個 Site 時自動帶入，否則要指定。範圍外的客戶或 Site 回 404（與不存在相同）。
- **錯誤**：422 `{"code","lines"}`（`no_targets`、`too_many_lines`、`invalid_target` 附行號、`too_many_targets`）；422 `tenant_required`／`site_required`／`unknown_site`；403 `{"code":"inspection_target_not_allowed","targets":[...]}`（列出不允許的目標，整批都不執行）；429 `inspection_queue_full`；503 佇列無法使用（這一批已寫入的筆數立即改為失敗）。
- **逾時與遺失**：佇列中的工作 10 分鐘後過期；`queued`／`running` 超過 10 分鐘的結果顯示為失敗 `inspection_lost`，也不再算入未完成筆數。worker 之後才拿到這種工作時直接記為遺失，不執行。worker 的工作期限（125 秒）遠小於 10 分鐘。
- **到期警告天數**：結果屬於客戶時用該客戶的到期門檻（`expiry_threshold_days`），平台層級用 30 天。

### worker

- 佇列只帶結果 id 與 trace id（`{"id","trace_id"}`，不接受其他欄位）；worker 從資料表讀目標、重新解析，每條連線照樣經位址防護。
- 流程：鎖定該筆 → 不是 `queued` 就略過 → 改為 `running` 並提交 → 執行 WP-3b 的檢測 → 寫回報告或錯誤代碼。worker 端的例外只記錄類型，不記內容。
- 原本 WP-3b 的「api 等待結果」用戶端（`ArqEgressClient.inspect()`）改為 `enqueue_inspection()`，api 不再等待檢測結果。

### 稽核

| 動作 | 寫入者 | 內容 |
| --- | --- | --- |
| `inspection.run` | api（使用者） | 成功與失敗都寫；`object_id` 為 `batch_id`；`details`：輸入行數、展開後目標、各筆 id、被拒的目標 |
| `inspection.complete` | worker（`system`） | 每筆一則，沿用同一個 trace id；成功或失敗（`reason` 為錯誤代碼）；`details`：種類、目標、`batch_id`、建立者、結論 |
| `inspection.fullchain_download` | api（使用者） | 下載的位址與各張憑證的 SHA-256 |

列表與單筆讀取不稽核（M1a「讀取不稽核」）。

### 測試

`tests/test_inspections_api.py`（以固定的探測結果代替連線）：系統管理員批次與萬用字元展開、報告與兩種稽核；探測失敗的結果與稽核；輸入錯誤的行號、行數與目標數上限、子網域設定去重與格式錯誤；佇列無法使用時整批失敗；未完成筆數上限、10 分鐘後顯示遺失且不再計數、worker 拿到遺失或已完成的工作；客戶帳號的 SAN 範圍（萬用字元、IP SAN、多一層子網域、`domain@ip`、別的客戶的憑證）；Site 帳號（自己 Site 與共用的憑證、別的 Site 被拒、自動帶入 Site、指定別的 Site 或客戶為 404）；系統管理員指定歸屬；各角色權限（唯讀能看不能做、稽核員都不行）；客戶、Site、平台層級的結果互相看不到（列表、單筆與 fullchain 都 404）；fullchain 內容與順序、稽核。`tests/test_inspection_job.py`：佇列用戶端、worker 期限小於遺失時間。`tests/test_rbac.py`：新權限的對照表。

### 已知限制

- 前端的權限型別與畫面在 WP-6；這個 PR 只有 API。
- 檢測範圍以憑證庫的 SAN 為準；要檢測不在憑證庫的主機，客戶帳號需請系統管理員代為檢測（M4 的監測端點清單另議）。
- 沒有刪除與自動清除（M3-Q10）。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #36，2026-12-07 15:35（main `75ef95d`） |
| 實測（2026-12-07 15:37，crx-dev，`crx-dev-m3-wp4a-check.sh`） | 23 項全部通過：系統管理員（TOTP）一批三個目標各一次，worker 在 180 秒內完成，gis.moa.gov.tw 結論 ok、www.twca.com.tw 結論 warning（IPv6 連不到）、expired.badssl.com 結論 error；gis 的 fullchain 3 張；`*.twca.com.tw` 展開 8 筆全部完成（不存在的子網域是「完成、結論 error」：解析不到位址記在報告裡，不是工作失敗）；輸入錯誤的行號與行數上限；客戶帳號檢測不在自己憑證 SAN 的目標與 `domain@ip` 都是 403，看不到平台層級的結果（單筆 404、列表 0 筆）；三種稽核都有，`inspection.complete` 由 system 寫入，失敗的送出有失敗紀錄 |

## M3 WP-4b：檔案與版本檢測（2026-12-07）

範圍：M3 第四個工作包的後半，同一份授權（AUTH-WP-4，2026-12-07 14:44）。分支 `feat/m3-wp4b-file-version`，從 main `75ef95d` 開。時間為台北時間。

### 檔案檢測 `POST /api/inspections/file`

- 輸入與憑證匯入相同：`{"files": [{"data": base64}], "password"?, "tenant_id"?, "site_id"?}`，格式 PEM、DER、P7B、PKCS#12，可附私鑰；上限沿用匯入的系統設定（大小、檔案數、憑證數、KDF 等，M2-Q23）。歸屬規則同線上檢測。
- 檔案在匯入用的隔離子程序（`app/certs/isolation.py`，有 CPU 與記憶體限制）讀取（`app/certs/inspect_file.py`）。子程序只回傳公開憑證（DER，依上傳順序、去重）與私鑰是否屬於葉憑證；私鑰與密碼不寫入資料庫、佇列、log 或稽核。
- **私鑰（M3-Q19）**：私鑰上傳關閉時（`CRX_CERT_KEY_UPLOAD_ENABLED=false`），附私鑰的檔案回 422 `private_key_upload_disabled`，不寫入結果。成對結果存在 `key_pair_result`（`match`／`mismatch`）；不成對時報告有 `private_key_mismatch`（錯誤）。找不到唯一的葉憑證時不判斷成對（`key_pair_result` 為空）。
- 讀不出任何憑證（格式錯誤、密碼錯誤、超過上限）回 422 `{"code":"inspection_file_rejected","findings":[...]}`，內容只有固定代碼與數字，與匯入相同。子程序忙碌時 503 `import_busy`。
- 檢測：不連線，沒有主機名稱；規則引擎照檔案中的順序判斷（WP-3a 的檔案入口），缺中繼時一樣經 AIA 補上，並做葉與中繼的廢止查詢。報告只有一個位址（沒有 IP，`probe_result` 為 `file`），fullchain 下載同樣可用。
- nginx 為 `/api/inspections` 設定與匯入相同的 2 MB 上限與記憶體緩衝（請求含私鑰與密碼，不寫暫存檔）；api 也對超過上限的 `Content-Length` 直接回 413。

### 版本檢測 `POST /api/inspections/version`

- `{"certificate_id", "version_id", "site_id"?}`。憑證必須同時在 `cert.read` 與 `inspect.run` 的讀取範圍內（M2 的憑證範圍規則：Site 帳號只看自己 Site 與共用的憑證），版本必須屬於該憑證，否則 404。
- 結果屬於憑證的客戶（系統管理員做的也一樣，不會是平台層級）；指定的 Site 必須是憑證連結的 Site，或憑證為共用，否則 422 `certificate_not_in_site`。
- worker 讀該版本的葉與鏈（公開憑證）檢測，方式同檔案檢測；版本在排隊期間被刪除時為失敗 `inspection_version_not_found`。

### 稽核

- `inspection.run` 的 `details`：檔案檢測記檔案數、格式、讀取發現的代碼、憑證數、成對結果（鍵名 `pairing`，避開 M1d 對含 `key` 的鍵名遮蔽）；版本檢測記憑證與版本 id。
- `inspection.complete` 加上 `certificate_id`、`version_id`。

### 與計畫的差異【判讀】

- 計畫第 4 節「檔案檢測沒有主機名稱，`no_san` 為警告」：沿用 WP-3a 檔案入口的判斷，沒有另外調整。
- 私鑰上傳關閉時回 422（照 M3-Q19 的建議）；M2 新增版本時同樣情況回 403，兩者狀態碼不同，錯誤代碼相同。

### 測試

`tests/test_inspection_file_version.py`：子程序的讀取結果只含公開資料（成對、不成對、沒有葉、亂碼、檔案數上限）；附私鑰的 PEM 成對、別的私鑰不成對（錯誤）；PFX 密碼與私鑰不出現在結果與稽核、密碼錯誤 422；私鑰上傳關閉時被拒且不寫入、只有憑證時可以；DER、P7B、亂碼、413；權限與跨客戶；版本檢測的報告與稽核、系統管理員的結果屬於憑證的客戶；Site 帳號只能檢測自己 Site 與共用的憑證、別的客戶 404、唯讀 403、版本不屬於憑證 404、`certificate_not_in_site`；版本在排隊期間被刪除。

### 已知限制

- 檔案檢測沒有主機名稱，不判斷名稱是否相符。
- 版本檢測用的是憑證庫裡存的鏈（匯入時建好的），不是設備上實際送出的鏈；後者要用線上檢測。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #37，2026-12-07 16:00（main `88e2a7f`） |
| 實測（2026-12-07 16:11，crx-dev，`crx-dev-m3-wp4b-check.sh`，私鑰上傳開啟） | 19 項全部通過：gis.moa.gov.tw 實際送出的 5 張做檔案檢測，結論 ok、5/5 平台信任，fullchain 可下載；測試憑證附同一把私鑰為 match、附別的私鑰為 mismatch（錯誤）、不附私鑰時成對結果空白；PFX（隨機密碼）為 match，稽核沒有密碼；亂碼 422 `inspection_file_rejected`；3 MB 請求被 nginx 擋下（413）；Beta銀行的 star-nchc 版本檢測完成、5/5 平台信任，報告有兩筆 `revoked`；不存在的版本 404；檔案與版本檢測都有稽核紀錄 |
| 廢止結果確認（16:17，`crx-dev-m3-revoked-detail.sh`） | 兩筆都是 OCSP 回覆的真實廢止，原因 `superseded`：中繼 TWCA SSL Certification Authority（CYBER Root 下，2023-02-23 簽發）廢止於 2026-11-05T17:00:00Z，葉 `*.nchc.org.tw` 廢止於 17:33:21Z。這與 TWCA 公告的中繼憑證更換一致（序號隨機性不符 CA/Browser Forum 要求，舊中繼須於 2026-11-06 00:00 前廢止，客戶以原金鑰重新簽發）。M2 匯入的是舊憑證，判為錯誤是正確結果，不是誤判。5/5 平台信任是因為各平台的信任庫只看路徑，不看廢止 |

## M3 WP-5：本次更換政策（2026-12-07）

範圍：M3 第五個工作包。計畫 `WP-5-Plan.md`，專案負責人 2026-12-07 16:06 核准（AUTH-WP-5，第 6 節的建議全部照用）。分支 `feat/m3-wp5-replacement-policy`，從 main `88e2a7f` 開。畫面在 WP-6。時間為台北時間。

### 決定

| 編號 | 決定 |
| --- | --- |
| M3-Q07 | 客戶層級＋平台層級：系統管理員建平台政策（所有客戶的檢測都套用），客戶管理員建自己客戶的政策；每層可多組，名稱在同一層級內不重複 |
| M3-Q20 | 依「葉的簽發者是政策的新中繼或舊中繼」自動判斷適用；worker 檢測時套用並寫進報告（快照，之後改政策不影響已存的結果） |
| M3-Q21 | 「已完成」包含「憑證鏈正確」：該位址沒有錯誤才算已完成 |
| M3-Q22 | 新增權限 `policy.manage`：系統管理員（平台與所有客戶）、客戶管理員（自己客戶）；有 `inspect.read` 的人可以看平台政策與自己客戶的政策 |
| M3-Q23 | 不影響綠黃紅結論，報告另列 |

### 資料表 `replacement_policy`（migration `0012`）

`tenant_id`（NULL = 平台）、`name`（同層級唯一）、`description`、`enabled`、`new_intermediates`（1～10 張）、`old_intermediates`（0～10 張）、`expected_chain`（NULL 或 1～10 張，新中繼在前、往上到根）、`issued_after`、`created_by`、`created_at`、`updated_at`。憑證存公開的 DER（只收 CA 憑證），比對用 SHA-256 指紋。客戶刪除時政策一起刪除。

### 規則（`app/checker/policy.py`）

對每個位址的應有鏈：
- **適用**：葉的簽發者（應有鏈第二張）是新中繼或舊中繼之一；不適用的政策不列出。
- **已完成**：以下全部成立；否則**未完成**並列出原因代碼：
  - 簽發者是新中繼（`policy_old_intermediate`）；
  - 有設應有鏈時，葉以上的應有鏈與政策相同（`policy_chain_mismatch`）；
  - 有設發行日時，葉的 notBefore 晚於該時間（`policy_issued_too_early`）；
  - 該位址沒有錯誤，含廢止（`policy_chain_has_errors`）。
- 結果放在報告每個位址的 `policies`（`policy_id`、當時的名稱、`done`／`not_done`、原因）。線上檢測多個 IP 時各自判斷；檔案與版本檢測同樣套用。
- 套用的政策：結果所屬客戶的啟用政策＋平台的啟用政策；平台層級的檢測只套用平台政策。

### API（`/api/replacement-policies`）

| 方法與路徑 | 權限 | 說明 |
| --- | --- | --- |
| `GET ""` | `inspect.read` | 平台政策與自己客戶的政策；`tenant_id` 可縮小到某客戶＋平台 |
| `GET /{id}` | `inspect.read` | 單筆，各憑證附主體、簽發者、效期、指紋與 PEM |
| `POST ""` | `policy.manage` | 系統管理員不給 `tenant_id` 為平台政策；客戶管理員自動帶入自己的客戶 |
| `PATCH /{id}` | `policy.manage` | `expected_chain: []` 取消鏈檢查、`clear_issued_after: true` 取消發行日 |
| `DELETE /{id}` | `policy.manage` | 已存的報告保留當時的政策名稱與結果 |

- 錯誤：憑證讀不出、一個項目不只一張 422 `policy_certificate_invalid`；不是 CA 422 `policy_certificate_not_ca`；含私鑰 422 `policy_private_key_not_allowed`（都附欄位與位置）；名稱重複 409 `policy_name_taken`；範圍外 404；客戶管理員改平台政策 403。
- 稽核：`replacement_policy.create`／`update`／`delete`，成功與失敗都寫；details 記名稱、各欄的指紋清單、發行日；修改記 `changes`（前後值）。讀取不稽核。

### 測試

`tests/test_replacement_policy.py`（規則，本機測試 PKI）：已完成、舊中繼、不適用、鏈不同與發行日太早、位址有錯誤、多個 IP 各自判斷、檔案報告與 JSON 往返、沒有政策時不變。`tests/test_replacement_policies_api.py`：平台與客戶政策、客戶管理員不能改平台政策與別的客戶的政策、唯讀與 Site 管理員能看不能建、稽核員 403；非 CA、私鑰、亂碼、多張、名稱重複與各自的失敗稽核；修改的前後值與刪除；worker 套用自己客戶與平台的啟用政策（停用的、別的客戶的、不適用的都不套用），平台層級的檢測只套用平台政策。`tests/test_rbac.py`：`policy.manage` 的對照表。

### 已知限制

- 已存的結果不會因為新增或修改政策而重算，要重新檢測。
- 政策只看葉的直接簽發者；交互憑證造成的多條路徑以報告的應有鏈為準。
- 前端權限型別與政策管理畫面在 WP-6。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #38，2026-12-07 17:19（main `2ad5c36`） |
| 實測（2026-12-07 17:43，crx-dev，`crx-dev-m3-wp5-check.sh`） | 15 項全部通過：www.twca.com.tw 送出的鏈是 EVSSL SubCA，經 CYBER Root CA G3 的交互憑證往上，以 EVSSL SubCA 為新中繼的政策為「已完成」；同一政策把發行日設為明天時為「未完成」（`policy_issued_too_early`），綠黃紅結論不變；Beta銀行的 star-nchc 版本（舊 TWCA SSL Certification Authority 簽發、已廢止）套用「新：更換後的 TWCA SSL Certification Authority、舊：原中繼」的政策為「未完成」（`policy_old_intermediate`、`policy_chain_has_errors`）；政策建立、修改、刪除與名稱重複（409）的稽核都有。gis.moa.gov.tw 目前的葉已由更換後的 TWCA SSL Certification Authority（主體沒有 OU）簽發 |

## M3 WP-6a：檢測畫面（2026-12-07）

範圍：M3 第六個工作包的前半。計畫 `WP-6-Plan.md`，專案負責人 2026-12-07 17:48 核准（AUTH-WP-6，第 6 節的建議全部照用）。分支 `feat/m3-wp6a-inspection-ui`，從 main `2ad5c36` 開。憑證明細的版本檢測、政策管理畫面與萬用字元子網域設定在 WP-6b。時間為台北時間。

### 決定

| 編號 | 決定 |
| --- | --- |
| M3-Q24 | 側欄新增「檢測」群組：新檢測、檢測紀錄、更換政策（WP-6b）、信任庫（原本在第一層，移入群組） |
| M3-Q25 | 憑證鏈圖自行用 Naive UI 卡片與 CSS 畫（`ChainGraph.vue`），不加圖表套件 |
| M3-Q26 | 多個 IP 時先列位址表（結論、TLS、葉是否與其他位址不同），下方每個 IP 一個分頁 |
| M3-Q27 | 送出一個目標直接到結果頁；多個目標到「檢測紀錄」並篩選該批次。每 2 秒輪詢一次；結果頁 3 分鐘後停止並提示可重新整理 |
| M3-Q08 | 匯出 JSON 與「列印／存成 PDF」（瀏覽器列印，暫時切成淺色主題，不儲存偏好），不加 PDF 套件 |
| M3-Q28 | 伺服器類型修正建議：通用三步驟，加上各類型（nginx、Apache、IIS、FortiGate、FortiGate SSL VPN、Palo Alto、GlobalProtect、F5 BIG-IP、Proxmox VE）一句設定位置 |
| M3-Q29 | 新檢測頁不放「版本」分頁；版本檢測從憑證明細進入（WP-6b） |
| 報告加 TLS 版本 | 專案負責人 2026-12-07 核准在 6a 一併修改後端：報告每個位址加 `tls_version`（協商的版本）與 `protocols`（各版本 `supported`／`unsupported`／`unknown`）。探測（WP-2）原本就有這些資料，WP-3a 的報告沒有帶出。舊的結果沒有這兩欄，畫面顯示「沒有紀錄」 |

### 畫面

| 路徑 | 權限 | 內容 |
| --- | --- | --- |
| `/inspections/new` | `inspect.run` | 線上（每行一個目標，提示格式與上限）與檔案（格式同憑證匯入，私鑰上傳關閉時不能附私鑰）兩個分頁；系統管理員可選客戶或「平台層級」；可選 Site。檔案大小與數量在送出前先檢查；密碼送出後清空 |
| `/inspections` | `inspect.read` | 篩選類型、結論、狀態、建立時間、批次；有排隊或執行中的結果時每 2 秒更新 |
| `/inspections/:id` | `inspect.read` | 結論橫幅（各平台信任與否）、位址表與每個 IP 的分頁；每個位址：TLS 版本、伺服器類型與修正建議、實際送出的鏈（順序錯誤標示「1 → 2」）、憑證鏈圖、各平台的路徑、問題與建議、fullchain 下載、更換政策結果。按鈕：開啟憑證（版本檢測）、再檢測一次（線上與版本）、匯出 JSON、列印 |

- 憑證鏈圖：由葉往根，每層一張卡片（層級、葉／中繼／交互憑證／根、來源），顯示簽發者、到期日、該層的問題與廢止結果，可展開完整欄位與 PEM。同主體有自簽版本的中繼標為「交互憑證」。
- 問題文字依代碼翻譯（`inspection.findings.*`），附上報告的參數；原始英文訊息不顯示。
- 列印隱藏頂列、側欄、路徑導覽與按鈕；區塊不跨頁切開。
- 前端權限型別加入 `inspect.run`、`inspect.read`、`policy.manage`。

### 測試

後端 `tests/test_checker.py`：TLS 版本進入報告（成功與失敗的位址）、沒有這兩欄的舊報告仍能讀取、檔案報告為空值。前端 `composables/inspections.spec.ts`：目標解析、鏈的層級與交互憑證、送出順序、平台路徑、問題排序、匯出檔名、輪詢的停止與時間上限；`views/pages.spec.ts`：三個頁面可顯示、按鈕規則、表格欄位設定；`stores/preferences.spec.ts`：列印時是淺色主題、不儲存、印完還原。

### 已知限制

- 畫面沒有自動化的瀏覽器測試，由專案負責人依 PR 的手動檢查清單驗證（M3-Q09 的 TWCA 截圖在 M3 驗收前補；2026-12-08 以一張截圖比對，見「M3 驗證：TWCA 比對（M3-Q09）與規則測試補強」）。
- 「列印／存成 PDF」的版面依瀏覽器而定。
- 結果頁 3 分鐘後停止輪詢；worker 仍在執行時要手動重新整理。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #39，2026-12-07 20:29（main `71093b0`） |
| 實測（2026-12-07 20:35，crx-dev，`crx-dev-m3-wp6a-check.sh`） | 10 項全部通過（第一次執行停在腳本本身的錯誤，修正後重跑）：三個新路徑由 nginx 回前端首頁、前端為新版；gis.moa.gov.tw 的報告有 `tls_version`（TLSv1.3）與 `protocols`（tls1_0、tls1_1 不支援，tls1_2、tls1_3 支援）；結果可讀、列表正常。「舊結果可讀」那一項抓到的是 20:33 第一次執行時的新結果，WP-6a 之前的結果相容性只由單元測試證明 |
| 畫面（2026-12-07 22:50，專案負責人截圖） | 檢測紀錄（客戶管理員與系統管理員）、三行一批送出後只列該批、www.twca.com.tw 結果頁（位址表與分頁、TLS 版本、Apache 的處理步驟、送出順序含交互憑證、鏈圖與各平台路徑、資訊類問題）、*.twcc.ai 檔案檢測結果（缺中繼以 AIA 補上、只有 Microsoft 信任）。其餘手動項目（列印、客戶隔離、唯讀帳號、主題）未回報 |
| 回饋 | 檔案與版本檢測的紀錄看不到網域、客戶帳號不能用 `domain@ip` 做上線前檢測：兩者都在 WP-6b 處理（見下節）。指定由哪個 worker／agent 檢測：見下節「待決事項」 |

## M3 WP-6b：憑證庫整合與更換政策畫面（2026-12-07）

範圍：M3 第六個工作包的後半。計畫 `WP-6-Plan.md`（AUTH-WP-6，2026-12-07 17:48）。分支 `feat/m3-wp6b-policy-ui`，從 main `71093b0` 開。計畫原本寫「後端不改」；下表兩項後端修改由專案負責人在 WP-6a 實測後另外核准。時間為台北時間。

### 決定

| 項目 | 決定 |
| --- | --- |
| 檢測紀錄的網站憑證名稱 | 2026-12-07 23:16 核准（我的建議）。`probe_result.leaf_name`（migration `0013`）：worker 完成時記下網站憑證的 CN，沒有 CN 時用第一個 DNS SAN，再沒有用第一個 IP SAN；網站憑證是第一個位址應有鏈的第一張，沒有應有鏈時用第一張非 CA 憑證。migration 從已存的報告補上舊結果（規則複製在 migration 內，不引用程式碼）。檢測紀錄與結果頁標題：線上檢測照舊顯示目標，檔案與版本檢測顯示這個名稱，沒有時才顯示「上傳的憑證檔」「憑證庫的版本」 |
| M3-Q04 修改：客戶帳號的 `domain@ip` | 2026-12-07 23:17 專案負責人選「任何 IP」（我的建議是只限公開 IP）。網域在該客戶憑證的 SAN 範圍內時，可以指定任何 IP，包括私有位址，用於網站或 WAF VIP 切換上線前的檢測（SNI 與 HTTP Host 都用網域）。只寫 IP 的目標照舊須列在 IP SAN 中 |

**風險（M3-Q04 修改）**：客戶帳號可以讓平台的 worker 連到任何 IP 的指定埠（TLS 握手與一個 `GET /`），包括中控台所在的內部網段，等於能從 worker 的位置探測內部網段哪些位址與埠有回應（結果頁會顯示連線結果與伺服器類型）。worker 的位址防護照舊擋 loopback、link-local（含 169.254.169.254）、multicast、保留位址與 Docker 網段；其他私有位址不擋。部署時若 worker 能連到不該讓客戶探測的網段，要用防火牆限制 `crx_egress` 網段的出口。每次檢測都有稽核紀錄（目標含 IP）。

### 畫面

- **憑證明細**：版本表多一個「檢測」表格按鈕（有 `inspect.run` 時顯示；API 再檢查 `cert.read` 與 `inspect.run`），送出後進結果頁。「憑證鏈」對話框改用共用的 `ChainGraph`（沒有判斷與廢止結果，來源顯示「憑證庫保存」；「查看憑證資訊」顯示主體、簽發者、效期、序號、指紋）。M2 的補鏈功能不變。
- **更換政策** `/inspections/policies`（`inspect.read`；側欄「檢測」群組，在檢測紀錄與信任庫之間）：表格（名稱、層級、啟用、新中繼、舊中繼、應有鏈、發行日、更新時間）；有 `policy.manage` 時可新增、編輯、刪除（刪除用確認對話框）。平台政策只有系統管理員能改；客戶管理員看得到但沒有編輯按鈕。新增與編輯用對話框：每個憑證欄位可貼上多張 PEM 或從檔案載入（每個 PEM 區塊送成一個項目）；API 拒絕的憑證在該欄位顯示第幾張與原因；已存的憑證列出主體與指紋。清空應有鏈或發行日即取消該檢查。
- **系統設定**：「萬用字元檢查的子網域」，一行一個、1～30 個，依輸入順序儲存（重複的去掉）。
- **憑證鏈樣式**（專案負責人 2026-12-07 23:41 看 WP-6a 畫面後要求）：
  - 每層的左框加粗到 6px；檢測結果裡沒有問題的層用綠色（淺色用 `--status-valid`，深色用螢光綠 `#39ff88`），有問題的層照舊用警告或錯誤色；憑證庫保存的鏈（沒有判斷）維持強調色。
  - 深色主題的框線改用 `--input-border`，比原本的 `--hairline` 明顯。
  - 「第 N 層」改成副標題大小與一般文字色；層的類型（網站憑證、中繼憑證等）改成有框線、實心文字的標籤，取代 Naive UI 的無框 tag（深色主題幾乎看不到）。
  - 日期（`labels.date`，用在發行日、到期日與憑證列表的到期日）一律 `yyyy/mm/dd`，不分語系；含時間的欄位不變。
  - 深色的綠色原本用螢光綠 `#39ff88`，2026-12-08 00:11 改成下面的 GitHub 綠。
- **深色主題的綠色**（專案負責人 2026-12-08 00:11 決定「加進 PR #40，程式內覆寫」）：
  - 改用 GitHub 的綠色：綠色文字與框線用 `#2ea043`；綠色徽章（正常、信任、未廢止、有效、啟用等 `status-valid`）改成 `#238636` 實心底、白字、`#2ea043` 框線。白字對比 4.6:1。
  - 影響所有頁面：狀態徽章、結果頁的平台標籤與左框、鏈圖左框、Naive UI 的 success 色。淺色主題不變。黃、紅等其他狀態色仍是淡底色字。
  - 2026-12-08 00:16 追加：深色的橘色（`status-urgent`）改 GitHub 橘 `#f78166`、紅色（`status-critical`）改 GitHub 紅 `#f85149`；徽章仍是 15% 淡底色字（沒有要求改實心），Naive UI 的 warning、error 色跟著改。黃色（`status-soon`）、粉紅（`status-expired`）不變。
  - 2026-12-08 01:08 再改：深色的橘色改用專案負責人截圖取的 `#fe5327`（取代 GitHub 橘 `#f78166`），徽章仍是 15% 淡底色字。這個橘與紅色 `#f85149` 色相相近，「急迫」與「錯誤」主要靠徽章圖形（方點與三角形）與文字區分。合併：PR #42，2026-12-08 01:16（main `00102d3`）。
  - DS v1.3 的匯出檔（`docs/ui/`、`tokens.css`、`tokens.ts`、`components.css`）不改。覆寫放在 `styles/app.css` 與 `theme/naive.ts` 的 `DARK_GREEN`、`DARK_ORANGE`、`DARK_RED`。之後 DS 原稿更新深色 `status-valid` 並重新匯出時，要移除這兩處覆寫。
- **深色主題的表格框線**（專案負責人 2026-12-07 23:57）：所有表格（Naive UI DataTable，含固定欄的分隔線）在深色主題改用輸入框的框線色 `--input-border`，1px；淺色維持 `--hairline`。改在 `theme/naive.ts`，不動 DS 產生的 tokens。影響所有頁面的表格。
- **檢測紀錄的種類**（專案負責人 2026-12-07 23:46）：「種類」欄改為「線上」「上傳的憑證檔」「憑證庫的憑證」（原為「檔案」「憑證庫版本」）；「目標」欄只放名稱（檔案與版本檢測放網站憑證名稱，讀不出時顯示「—」），不再重複種類。

### 與計畫的差異【判讀】

- 計畫寫政策的憑證「沿用 `CertFileInput`」。它是憑證匯入用的（含 PFX 密碼與私鑰說明），不適合只收 CA 憑證的欄位，改成 PEM 文字框加「從檔案載入」。
- 「憑證鏈」對話框的憑證資訊沿用 M2 的欄位：存的鏈 API 沒有 DER，所以不顯示 PEM、金鑰與 SAN；要看完整資訊用版本檢測。

### 待決事項

- **指定由哪個 worker／agent 檢測**（專案負責人 2026-12-07 22:50 提出）：例如客戶端裝的 agent 檢測內部站台後把結果傳回中控台。M3 決定所有檢測都由中控台的 worker 執行（M3-Q01，W1）；crx-agent 在 M4，設計上只負責推送與推送前後確認，檢測與 Drift Scanner 的執行位置是 Q-31。屬於新需求，M4 規劃時先確認，不在 M3 實作。

### 測試

後端：`tests/test_checker.py`（名稱：CN、沒有 CN 時的 DNS 與 IP SAN、線上檢測取第一個有鏈的位址、沒有可命名的憑證、只有 CA 憑證的檔案）、`tests/test_inspection_file_version.py`（檔案與版本檢測的回應、列表與單筆都有 `leaf_name`）、`tests/test_cli_and_migrations.py`（0012 時存的檔案結果升級後補上名稱，未完成的線上結果為空）、`tests/test_inspections_api.py`（客戶帳號的 `domain@ip` 含私有位址可以；SAN 外的網域配 SAN 內的 IP 仍拒絕）。前端：`composables/replacementPolicies.spec.ts`（PEM 拆分、新增與修改的內容、取消檢查、錯誤的欄位與位置）、`composables/inspections.spec.ts`（存的鏈轉成鏈圖）、`views/pages.spec.ts`（版本檢測按鈕送出與進結果頁、唯讀沒有按鈕、鏈對話框用鏈圖、政策頁的權限、子網域設定只送有變的內容並拒絕空清單、紀錄的名稱）。

### 已知限制

- 前端不解析 PEM：剛貼上的憑證要儲存後才顯示主體與指紋，錯誤由 API 指出第幾張。
- `leaf_name` 是檢測當時的名稱；舊結果的名稱由 migration 從報告推得，報告讀不出時留空。

### 合併與實測

| 項目 | 結果 |
| --- | --- |
| 合併 | PR #40，2026-12-08 00:26（main `5577eae`），含 2026-12-07 23:41 之後追加的憑證鏈樣式、日期格式、紀錄種類名稱、深色表格框線與深色 GitHub 綠／橘／紅 |
| 實測（2026-12-08 00:33，crx-dev，`crx-dev-m3-wp6b-check.sh`） | 8 項全部通過：政策頁路徑由 nginx 回前端首頁、前端為新版；migration 0013 後完成的檔案與版本檢測 8 筆都有名稱（`*.twcc.ai`、`wp4b-test.example.com`、`*.nchc.org.tw`），沒有名稱 0 筆；子網域設定與政策 API 回 200；客戶管理員（Beta銀行）送 `www.nchc.org.tw@211.73.79.67` 回 202、檢測完成且只連該 IP，別的網域配同一 IP 回 403 |
| 回饋（2026-12-08 00:41） | 新檢測頁的範例加上 `網域@IP:埠`（後續修正，見下節） |
| 瀏覽器手動清單（2026-12-08 01:21，專案負責人） | 11 項全部沒問題 |

## M3 WP-6b 後續：新檢測頁的 `網域@IP:埠` 範例（2026-12-08）

專案負責人 2026-12-08 00:41 要求。新檢測頁「檢測目標」的範例加一行 `www.example.com@192.0.2.10:465`，說明文字加上「網域@IP:埠」。後端早已支援（`tests/test_probe_target.py`、`tests/test_inspections_api.py`），只改 i18n；`views/pages.spec.ts` 檢查提示文字。

合併：PR #41，2026-12-08 01:00（main `cbb4e58`）。01:05 專案負責人回報畫面沒有新範例：說明文字也是舊的，判斷為 crx-dev 的 nginx 映像尚未重建（前端在建 nginx 映像時編譯），已請他重建後確認。

## M3 驗證：TWCA 比對（M3-Q09）與規則測試補強（2026-12-08）

### M3-Q09：TWCA 截圖比對

- TWCA 的 SSL 憑證檢測服務已停止，專案負責人手上只有一張截圖（gis.moa.gov.tw，2026-11-05）。2026-12-08 01:32 決定：M3-Q09 以這一張截圖與 CertRoboX 同一網站的結果（2026-12-08 01:28，深色與淺色）比對，限制寫進驗收紀錄。
- 比對結果：一致。兩邊連到同一個位址、同一組憑證；結論（綠）、送出的 5 張憑證與順序、每張的判斷、各平台信任結果都相同。差異只在呈現：TWCA 顯示 TLS 1.2，CertRoboX 協商到 TLS 1.3（網站兩者都支援，差別在檢測端）；第 4、5 張（交互憑證與根）TWCA 畫成鏈的一層，CertRoboX 依各平台信任庫建路徑，標為「不在鏈上」的資訊，不影響綠黃紅；TWCA 分三組平台，CertRoboX 分五個（M3-Q02）。
- 限制：TWCA 服務已停，只有一個網站、一張截圖，兩次檢測相隔約一個月，不能代表 TWCA 工具的所有判斷項目。

### 規則測試補強

`/verify-milestone M3`（2026-12-08 01:40，main `00102d3`）發現三條規則沒有經過檢測規則引擎的直接測試。專案負責人 2026-12-08 06:58 決定先補測試再收尾。只加測試，程式不變（`tests/test_checker.py`）：

- `signature_invalid`：網站憑證的簽章改掉一個位元，名稱與金鑰識別碼仍指向送出的中繼，結果有一筆錯誤，指紋是該中繼；沒改的鏈沒有這個結果。
- `rsa_key_too_small`（M2 的規則）：RSA 1024 的網站憑證判為錯誤；RSA 2048 正常。
- `weak_signature_algorithm`（M2 的規則）：RSA 中繼用 SHA-1 簽的網站憑證判為錯誤；同一張用 SHA-256 簽時正常。

合併：PR #43，2026-12-08 08:52（main `a2a6645`）。crx-dev 實測（08:54，`crx-dev-m3-rule-tests-check.sh`）5 項全部通過，`test_checker.py` 71 項通過。

## M3 驗證與驗收（2026-12-08）

時間為台北時間。

### 驗證（`/verify-milestone`）

範圍：M3 開始前的 main `b675036`（PR #29）到 `00102d3`（PR #42）。M3 已全部合併到 main，`origin/main...HEAD` 是空的，所以改用這個範圍：13 個 PR（#30～#42）。2026-12-08 01:40 在雲端開發容器執行。

| 項目 | 結果 |
| --- | --- |
| 後端 | ruff、ruff format、mypy 通過；`pytest -m "not lab"` 1165 項通過、8 項 `lab` 未執行（依規則只在專案負責人要求時手動執行）。`lab` marker 已登記，不再出現 `PytestUnknownMarkWarning` |
| 前端 | lint、typecheck、build 通過；測試 292 項通過 |
| Compose | `config -q` 通過 |
| 安全檢查 | 機密不在 diff；新查詢經 tenant／site 過濾並有跨租戶測試；檢測、政策、信任庫的成功與失敗都寫稽核；api 只在 internal 網路，對外只由 worker 經 `app/egress` 執行；SSRF 防護有測試；Docker 網段讀 `.env`；沒有 jt-ipam 程式碼；未修改 `docs/design.md`、`CHANGELOG.md`、`docs/ui/`；按鈕符合 `pages.spec.ts` |
| 對外連線只連實驗室設備 | 通過（推送與寫入：沒有）。驗證時沒有文件記載實驗室網段；專案負責人 2026-12-08 09:01 提供 `10.16.0.0/24`、`172.16.0.0/24`，記入 `.claude/rules/security.md`。M3 沒有對設備推送、寫入或設備連線，程式與設定中也沒有寫死這兩段以外的設備位址（`tests/test_aia.py` 的 `172.16.0.9` 是模擬回應的位址過濾測試，不實際連線）。M3 的對外連線是唯讀的：信任庫來源（`ccadb.my.salesforce-sites.com`、`android.googlesource.com`，M3-Q03）、使用者輸入的檢測目標，以及憑證內的 OCSP／CRL／AIA 位址（M3-Q01、Q04、Q14），依核准的設計連到實驗室以外的站台，全部由 worker 經 `app/egress/guard.py` 過濾 |
| Planned 標記 | 過期：`app/probe` 已存在、`lab` marker 已登記，CLAUDE.md、`.claude/rules/connectors.md`、`verify-milestone` Skill 仍寫 Planned 或未登記。已在本次收尾修正 |

驗證後補了規則測試（PR #43，見上節）。收尾時在 main `a2a6645` 重跑後端：ruff、ruff format、mypy 通過，`pytest -m "not lab"` 1168 項通過。前端與 deploy 自 `00102d3` 起沒有變動，沿用驗證結果。

### 完成判準（M3 開始計畫）

| 判準 | 結果 |
| --- | --- |
| gis.moa.gov.tw 等實例的結果與 TWCA 工具一致 | 通過（有限制）：見上節 M3-Q09，只比對一個站台、一張截圖 |
| 每一條規則都有正反案例 | 通過：`tests/test_checker.py`；驗證時缺的 `signature_invalid`、RSA 1024、SHA-1 由 PR #43 補上 |
| 信任庫可更新並保留版本 | 通過：`tests/test_truststore_api.py`；crx-dev WP-1 39 項通過 |
| SSRF：平台本機、Docker 網段、metadata 一律擋；客戶超出範圍被拒 | 通過：`tests/test_egress.py`、`tests/test_probe.py`、`tests/test_inspections_api.py` |
| 跨租戶讀不到別人的檢測結果 | 通過：`tests/test_inspections_api.py`、`tests/test_inspection_file_version.py`、`tests/test_replacement_policies_api.py` |
| 每次檢測寫稽核（成功與失敗） | 通過 |
| 每個 WP 合併後在 crx-dev 實測 | 通過：各 WP 的結果記在各節「合併與實測」；未全數通過的項目都有原因（外部站台、已由後續 PR 修正） |

### 驗收

**專案負責人 2026-12-08 09:01 確認 M3 驗收通過。** 尚未回報的畫面檢查列為後續待辦，不影響驗收。

### 待處理（不影響 M3 驗收，另案處理）

- 畫面檢查尚未回報：crx-dev 重建 nginx 後新檢測頁的 `網域@IP:埠` 範例（PR #41）、深色橘色 `#fe5327`（PR #42）、結果頁列印／存成 PDF、客戶帳號只看得到自己客戶的檢測紀錄與政策（API 已有自動測試）、唯讀帳號沒有檢測與政策編輯按鈕。
- 深色主題的綠、橘、紅與表格框線是程式內覆寫；DS 原稿更新並重新匯出後要移除（見 WP-6b「畫面」）。
- 指定由哪個 worker／agent 檢測（Q-31）：M4 規劃時確認。**M4 規劃已確認**：放 M5（見下節 M4-Q04）。
- 實驗室網段已記入 `.claude/rules/security.md`；M4 推送開始時，Connector 與 crx-agent 的目標要對照這兩段。

## M4 推送框架（2026-12-08）

時間為台北時間。專案負責人 2026-12-08 10:52 核准 M4 開工計畫（AUTH-M4：範圍、工作包拆分與流程，以及 WP-1 的三個前置決定）。M4 拆成 WP-1 工作協定與 crx-agent 骨架、WP-2 資料表與推送工作、WP-3 Ubuntu／AlmaLinux Connector、WP-4 畫面、WP-5 Proxmox VE Connector、WP-6 FortiGate management Connector；每個 WP 開始前另外授權（AUTH-WP-n），合併後在 crx-dev 做本機同步測試。

### 前置決策

| 編號 | 決定 |
| --- | --- |
| M4-Q01（Q-01）Connector 介面 | `services()`、`read_binding()`（Precheck 時讀回目前綁定的物件，回滾要用）、`upload()`、`bind()`、`commit()`、`rollback()`、`cleanup()`；**沒有 `postcheck()`**（D2），TLS 確認由 crx-agent 呼叫 `app/probe`。沒有確認位址的 Linux 目標，結果為「已寫入、未確認」（v5「各設備推送方式」），列為結果判定表的一列 |
| M4-Q02 本機通道與機密 | arq 會把工作參數存在 Valkey，所以推送的 arq 工作只帶推送工作編號。worker 讀資料庫、經 `app/vault` 解密，組成工作訊息，經本機通道在同一程序內交給 crx-agent；通道仍先序列化成 JSON 再還原，訊息不落地、不進 log。M5 換成 WebSocket 時改用 agent 公鑰加密 |
| M4-Q04（Q-31）由哪個 worker／agent 檢測（專案負責人 2026-12-07 22:50 的需求） | 放 M5，跟客戶端 crx-agent 一起做。M4 只有 worker 內建的 agent，現在指定沒有差別；檢測照 M3-Q01 W1 由 worker 執行。工作協定的工作類型可擴充（目前只有 `push`） |

其餘待決事項（M4-Q03、Q05～Q16）在各 WP 開始前決定，見 M4 開工計畫。

## M4 WP-1：工作協定與 crx-agent 骨架（2026-12-08）

範圍：M4 的第一個工作包。專案負責人 2026-12-08 10:59 授權（AUTH-WP-1，含 W1-a～W1-g 的建議）。分支 `feat/m4-wp1-agent-protocol`，從 main `21669f2` 開。只有程式庫與測試：沒有 migration、API、畫面、worker 工作與新的相依套件。

### 程式位置與邊界（D3）

| 模組 | 內容 |
| --- | --- |
| `app/connectors/base.py` | Connector 介面（M4-Q01）、共用型別、`ConnectorError` 與固定的錯誤代碼、依設備種類登記的 `ConnectorRegistry`（WP-1 沒有登記任何設備） |
| `app/agent/protocol.py` | 工作協定 v1：`JobMessage`、`ResultMessage` |
| `app/agent/secrets.py` | 機密欄位型別 `Secret` |
| `app/agent/channel.py` | `Channel` 介面與模式 A 的 `LocalChannel` |
| `app/agent/policy.py` | agent 本地政策 |
| `app/agent/confirm.py` | Precheck／Postcheck 的 TLS 確認 |
| `app/agent/decision.py` | 結果判定（純函式） |
| `app/agent/runner.py` | 推送狀態機 `Agent` |

- `app/agent`、`app/connectors` 不載入 `app.api`、`app.db`、`app.models`、`app.core`、`app.auth`、`app.audit`、`app.vault`，也不載入 SQLAlchemy、asyncpg、FastAPI、Alembic、arq；`tests/test_agent_boundary.py` 在獨立的 Python 程序中檢查。
- `app.egress.guard` 會經 `app.core.config` 載入 SQLAlchemy，所以 agent 不 import 它：位址防護由呼叫端注入（`AgentPolicy.blocked`），模式 A 由 worker 傳入 `app.egress.aia.address_blocked`（WP-2）。

### 工作協定 v1

- 中控台送 `JobMessage`、crx-agent 回 `ResultMessage`，都是 JSON。不認得的欄位、版本與工作類型一律拒絕；驗證錯誤不帶輸入內容（可能是機密）。時間一律要帶時區。
- `JobMessage`：`protocol_version`、`job_id`、`trace_id`、`job_type`（目前只有 `push`）、`issued_at`、`deadline`，以及 `push`：設備（種類、管理主機與埠、登錄的 IP、參數、帳密）、服務、確認位址（`app/probe` 的目標格式，可以沒有）、新版本（葉憑證、鏈、私鑰、指紋、憑證簡稱、到期日）、Postcheck 的等待與重試、故障注入。
- `ResultMessage`：結果、原因代碼、Precheck／Postcheck／回滾確認的每次嘗試（每個位址的結果與指紋）、推送前綁定的物件、這次上傳的物件、每一步的時間與結果、警告、用了哪些故障注入。不含任何機密與設備回應原文。
- agent 先只讀 `protocol_version`、`job_id`、`job_type`，因此版本或類型不對時也能回一個「已拒絕」的結果。

### 機密（M4-Q02）

- 私鑰與帳密包在 `Secret` 中：`repr`、`str`、格式化字串、log、一般的 `model_dump` 都只顯示遮蔽值；不能 pickle（arq 用 pickle 傳參數，誤放進佇列會直接失敗）。只有通道序列化時加上 `context={REVEAL: True}` 才帶出原文（base64）；遮蔽值無法被解析回機密，所以沒有帶出原文的訊息送不出去。
- 工作結束時，agent 與中控台兩邊的 `Secret` 都覆寫清除（`bytearray`）。限制：Python 無法保證清除所有副本（例如 TLS、SSH 套件內部的複本、序列化時的 JSON 字串），做法是縮短存活時間、不留在結果、例外與 log 中。
- 非預期的例外只記型別，不記訊息（訊息可能來自看過機密的套件）。

### 結果判定（02 §2.2 與 W1-a）

| Precheck | 經過 | Postcheck | 結果 |
| --- | --- | --- | --- |
| 已是目標版本 | 不動設備 | — | `already_current` 已是最新 |
| 連得到 | 上傳、綁定、commit 成功 | 是新憑證 | `success` 成功 |
| 連得到 | 同上 | 不是新憑證或連不到 | 回滾 → 回滾確認是舊指紋 `rolled_back` 已回滾，否則 `rollback_failed` 回滾失敗 |
| 連不到 | 同上 | 是新憑證 | `success_unverified_before` 成功（推送前不可達） |
| 連不到 | 同上 | 連不到 | `unconfirmed` 未確認 |
| 連不到 | 同上 | 仍是舊憑證 | `failed_not_rolled_back` 失敗、未回滾（**W1-a 1**，不鎖定） |
| 沒有確認位址 | 同上 | — | `written_unconfirmed` 已寫入、未確認（M4-Q01） |
| 任意 | 上傳或綁定失敗，讀回的綁定與推送前相同 | — | `failed_unchanged` 失敗（未變更） |
| 連得到 | 綁定後才失敗（commit／reload）、讀回的綁定已改變或讀不到 | — | 回滾（**W1-a 2**） |
| 連不到或沒有確認位址 | 同上 | — | `unconfirmed` 未確認 |
| — | agent 政策拒絕 | — | `rejected` 已拒絕（沒有連設備） |

- 回滾的 Connector 呼叫失敗時仍做回滾確認，以實測結果判定（舊憑證回來了就是已回滾）。
- **W1-a 3**：確認位址解析到多個 IP 時，至少一個連得到，且每個連得到的位址都是預期的指紋，才算「是」。
- **W1-c**：Postcheck 指紋對了就是成功；送出的鏈缺少版本中的中繼憑證時記警告 `chain_incomplete`，不回滾。比對只用版本自己的鏈，不需要信任庫；自簽的根憑證不要求送出。
- **W1-d**：Precheck 讀回設備綁定失敗（例如帳密錯）時記 `failed_unchanged`，不上傳。
- 期限：只在上傳（第一個會改設備的步驟）之前檢查；設備可能已改變後就做完（回滾不會因為時間到而略過），各 Connector 自己控制每次呼叫的時間。
- 非預期的錯誤：上傳之前記 `failed_unchanged`，之後記 `unconfirmed`，代碼 `agent_error`。

### TLS 確認（D2）

- 用 `app/probe`，只做主要的握手與取鏈（本 WP 新增 `probe(..., details=False)`：不送 `GET /`、不逐一探測 TLS 版本），每次確認上限 30 秒。M3 的檢測照舊用完整模式。
- 葉憑證用 `app.checker.order.pick_leaf` 從送出的鏈中選出（伺服器順序錯了也能比對）。
- **W1-f**：推送後先等 5 秒，之後間隔 5、10、20、40、60 秒，共 6 次（約 2 分 20 秒），對上就停；中控台可依設備種類調整，各 Connector 的 WP 再依實機調整。回滾確認用同一組設定。Precheck 只做一次。

### agent 本地政策（M4-Q11 的程式部分）

- 只接受 agent 認得、且政策允許的工作類型。
- 管理位址：有登錄 IP 就只連它；沒有時，主機解析出的每個位址都要通過。確認位址解析出的位址也要通過，否則在連設備之前就拒絕。「通過」= 不被平台位址防護擋（loopback、link-local／metadata、Docker 網段等），且設定了允許網段時要在網段內。Connector 只能連 agent 檢查過的位址（`TargetInfo.address`）。
- 允許網段的 `.env` 設定與 worker 的接線在 WP-2。

### 故障注入（W1-e）

- 在 agent 層實作，各 Connector 不必另外做：`postcheck_mismatch` 把推送後的確認當成不符，真的執行回滾並確認舊憑證回來；`skip_rollback` 不呼叫回滾，用來在實機驗證「回滾失敗 → 鎖定」。
- 只有 agent 政策開啟時才接受，否則整個工作 `rejected`（沒有連設備）；結果中記錄用了哪些故障注入。開關的 `.env` 設定在 WP-2，預設關閉。

### 測試

- `tests/test_agent_runner.py`（24 項）：本機 TLS「設備」（綁定時換憑證）與假 Connector，涵蓋 `connectors.md` 的四種情況與判定表每一列、讀回失敗、服務不支援、期限、非預期錯誤、機密清除、兩種故障注入。
- `tests/test_agent_decision.py`：判定函式每一列、多位址的判定。
- `tests/test_agent_protocol.py`：`Secret` 不外露、不能 pickle、清除；訊息 JSON 往返；不合法的欄位被拒且錯誤不帶輸入；版本、類型、格式錯誤的訊息回「已拒絕」；本機通道。
- `tests/test_agent_policy.py`：允許網段、IPv4-mapped、平台位址防護、工作類型、管理位址與確認位址不允許時不連設備、未登記的設備種類、故障注入未開啟。
- `tests/test_agent_boundary.py`：模組邊界。
- `tests/test_probe.py`：新增 `details=False`。

### 與計畫的差異【判讀】

- `app/probe/tls.py` 新增 `details` 參數（計畫寫「呼叫 `app/probe`」，沒寫要改它）。推送後要重複確認多次，每次都送 `GET /` 並探測四個 TLS 版本，等於對剛重啟服務的設備多連五次，沒有必要。預設值不變，M3 的行為不變。
- `Secret` 放在 `app/agent/secrets.py`，`app/connectors/base.py` 引用它（Connector 需要拿到帳密與私鑰）。所以 `app/agent/__init__.py` 不 import 任何子模組，避免循環引用。

### 已知限制

- 沒有任何真的 Connector，也還沒接到 worker：WP-1 的程式只在測試中執行。
- 模式 A 的本機通道在序列化時會產生一個含機密的 JSON 字串（Python 字串無法覆寫），只存在於同一程序的記憶體中，用完即釋放。

### 合併與本機測試

- PR #46 由專案負責人 2026-12-08 11:40 合併（main `0c85e2b`）。
- crx-dev 本機同步測試（`crx-dev-m4-wp1-check.sh`）2026-12-08 11:49 通過 10 項、失敗 0 項。腳本結尾印的「預期 9 項」是撰寫時數錯，實際檢查項目是 10 項。

## M4 WP-2a：推送目標與綁定（2026-12-08）

範圍：M4 WP-2 的第一個 PR。專案負責人 2026-12-08 11:59 授權（AUTH-WP-2：資料表草案 M4-Q03、M4-Q08／Q09／Q11、W2-a～W2-h 全依建議）。分支 `feat/m4-wp2a-targets`，從 main `0c85e2b` 開。WP-2b（推送工作、worker、`.env` 設定）另一個 PR。

### WP-2 的決定（AUTH-WP-2）

| 編號 | 決定 |
| --- | --- |
| M4-Q03 資料表 | `target`、`binding`（WP-2a）與 `push_job`、`push_job_step`（WP-2b）依 WP-2 計畫第 2 節的欄位 |
| M4-Q08 推送觸發 | M4 只做手動「立即推送」與 API 錯誤的自動重試；新版本自動推送、維護時段放 M7，所以不加自動推送欄位 |
| M4-Q09 延後清理 | 系統設定 `push_cleanup_days` 預設 30；每天送「清理」工作（工作協定新增 `cleanup` 類型），永遠保留目前與前一版（WP-2b） |
| M4-Q11 設備允許網段 | `.env` 的 `CRX_AGENT_DEVICE_NETWORKS`（CIDR，逗號分隔）；crx-dev 設 `10.16.0.0/24,172.16.0.0/24`（WP-2b） |
| W2-a 設備種類與參數 | 不改 Connector 介面；在 `app/connectors/devices.py` 登記「設備定義」：種類、參數格式、帳密格式、預設埠、可用服務、Postcheck 設定。API 只接受已登記的種類 |
| W2-b 綁定的憑證範圍 | 憑證要屬於目標的客戶，且是全客戶共用（沒有連任何 Site）或已連到目標的 Site；否則 422 |
| W2-c Site 管理員看自己 Site 的稽核 | WP-2b |
| W2-d 自動重試 | 只對 `device_unreachable`、`device_timeout`、`device_api_error` 在 60 分鐘後重試一次（WP-2b） |
| W2-e 卡住的工作 | `running` 超過 30 分鐘記 `unconfirmed`／`worker_lost`，不重試（WP-2b） |
| W2-f `CRX_AGENT_DEVICE_NETWORKS` 空值 | 不允許連任何設備（WP-2b） |
| W2-g 故障注入開關 | `.env` 的 `CRX_AGENT_FAULT_INJECTION` 預設 `false`；API 不接受故障注入參數（WP-2b） |
| W2-h 刪除目標 | 有進行中的推送時拒絕；推送紀錄保留（WP-2b 加上進行中的檢查） |

### 資料表（migration `0014`）

- `target`：客戶、Site（複合外鍵 `(site_id, tenant_id)` → `site`，`RESTRICT`）、名稱（同客戶不重複）、種類（CHECK 只限格式）、管理主機與埠、登錄的 IP（`inet`）、參數（`jsonb` 物件）、帳密（vault 密文）與設定時間、管理介面憑證釘選（最多 10 個指紋）、SSH 主機金鑰、鎖定欄位（`locked_at`、`lock_code` 一起有或一起沒有，`lock_job_id`）、建立與更新時間。
- `binding`：客戶、目標（複合外鍵，刪除目標時一起刪除）、服務（同目標不重複）、憑證（複合外鍵，同客戶，`RESTRICT`）、確認位址、目前版本、實測指紋與時間、`agent_id`（M5 才有 `agent` 資料表，沒有外鍵）、建立與更新時間。
- 【判讀】`binding.current_version_id` 加了複合外鍵 `(current_version_id, certificate_id)` → `cert_version`，保證目前版本一定是綁定的憑證的版本（比照 `certificate.current_version_id`）。計畫的欄位表只寫「uuid NULL」，欄位本身沒變，只多一個約束。
- 憑證沒有刪除功能，所以 `RESTRICT` 目前不會擋到任何操作。

### 權限

- 新權限 `target.manage`（`rbac.py`，核心程式）：系統管理員、客戶管理員、Site 管理員。新增／修改／刪除目標與綁定、寫入帳密（WP-2b 起還有解除鎖定）。
- 讀取沿用 `cert.read`，依目標的 Site 過濾（`Principal.site_filter`）。範圍外 404；看得到但不能改 403。
- 目標放在哪個 Site：要能讀該 Site（否則 404）且有 `target.manage`（否則 403）。移到另一個 Site 時兩個 Site 都要是自己的，稽核在兩個 Site 各寫一筆。目標不會換客戶。

### API

| 路徑 | 說明 |
| --- | --- |
| `GET /api/device-kinds` | 已登記的設備種類，含參數與帳密的格式（JSON Schema），給 WP-4 的表單用。【判讀】計畫沒列這支，是表單需要的唯讀資料 |
| `GET /api/targets`（`tenant_id`、`site_id`、`kind` 篩選）、`GET /api/targets/{id}` | 回應不含帳密，只有 `credential_set`、`credential_set_at`；SSH 主機金鑰只回 `ssh_host_key_set`；含 `binding_count` |
| `POST /api/targets` | 種類必須已登記（`target_kind_unknown`）；參數依設備定義驗證（`target_params_invalid`，只列欄位名）；主機名稱依 `app/probe` 的規則轉成小寫 ASCII（`target_host_invalid`）；埠未填用種類的預設埠 |
| `PATCH /api/targets/{id}` | 名稱、Site、主機、埠、IP（`null` 清除）、參數（整組取代）。種類不能改。移 Site 時，已綁定的憑證都要能用在新 Site（`binding_certificate_out_of_scope`） |
| `DELETE /api/targets/{id}` | 綁定一起刪除；稽核記名稱、種類與服務清單 |
| `PUT /api/targets/{id}/credential` | 依設備定義驗證後經 `app/vault/target_credentials.py` 加密（purpose `target.credential:<客戶>:<目標>`）。不回傳；錯誤只列欄位名；稽核只記「是否取代舊的」 |
| `GET/POST /api/targets/{id}/bindings`、`PATCH/DELETE /api/bindings/{id}` | 服務要在設備定義的清單中（`binding_service_unsupported`）；同服務重複 409；確認位址依 `app/probe` 的格式（`binding_confirm_invalid`）；憑證讀不到 404，範圍不符 422（W2-b）。換憑證時清除目前版本 |
| `GET /api/certificates/{id}/bindings` | 憑證明細的綁定頁籤（WP-4）；只列出呼叫者讀得到的目標上的綁定 |

- 刪除 Site 時若還有目標，回 409 `site_has_targets`（`routes/tenants.py`），不靠資料庫的 `RESTRICT` 錯誤。
- 寫入都經 `Auditor.action()`：成功與失敗各寫一筆，修改記前後值；讀取不稽核（M1a）。

### 帳密（只能寫，不能讀）

- 帳密格式由設備定義的 pydantic 模型決定（機密欄位用 `SecretStr`）；存的是驗證後的 JSON，交給 Connector 時是 `Secret`。
- `app/vault/target_credentials.py` 是唯一的加解密入口。解密函式 `open_target_credential` 目前沒有任何呼叫者，`tests/test_target_credentials.py` 檢查呼叫者清單；WP-2b 的推送服務加入時是需要審閱的變更。
- 稽核的鍵名會遮蔽含 `credential` 等字的欄位；帳密 API 的稽核本來就不放任何帳密內容。

### 測試

- `tests/test_targets_api.py`：沒有登記設備時拒絕所有種類；設備種類清單；建立與各種驗證錯誤（不回傳輸入值）；跨客戶、跨 Site 的 404，唯讀、操作員的 403，稽核人員讀不到；修改、移 Site（兩筆稽核）；帳密只能寫（回應、清單、稽核都找不到 canary 值；vault 解密只認該目標）；綁定的憑證範圍（W2-b）、服務、確認位址、換憑證清除目前版本、憑證明細的綁定清單依讀取範圍過濾；刪除目標連同綁定；Site 有目標時不能刪。
- `tests/test_device_definitions.py`、`tests/test_target_credentials.py`、`tests/test_rbac.py`（新權限）、`tests/test_cli_and_migrations.py`（`0014` 往返；資料表與模型一致）。

### 已知限制

- 沒有登記任何設備種類（WP-3 起才有 Connector），所以在 crx-dev 上還建不了目標；自動測試用測試專用的設備定義。
- 憑證改連的 Site 之後，既有綁定可能不再符合 W2-b；憑證修改不會擋，WP-2b 的推送在送出前會再檢查一次。
- 變更管理主機或 IP 不會清除釘選的指紋與 SSH 主機金鑰（換了設備時要另外重設，WP-3／WP-5 處理）。

### 合併與本機測試

- PR #47 由專案負責人 2026-12-08 13:29 合併（main `34551ef`）。
- crx-dev 本機同步測試（`crx-dev-m4-wp2a-check.sh`）2026-12-08 13:36：12 項中 11 項通過。未通過的一項是「稽核 target.create 失敗紀錄」，原因是腳本本身的錯（Python f-string 裡的反斜線跳脫，讀取稽核的那一行直接語法錯誤），不是產品問題；腳本已修正，TOTP 改為不顯示輸入。產品端的同一個行為由 `tests/test_targets_api.py` 驗證（失敗的建立有稽核、原因 `target_kind_unknown`）。

## M4 WP-2b：推送工作（2026-12-08）

範圍：M4 WP-2 的第二個 PR，依 AUTH-WP-2（2026-12-08 11:59）。分支 `feat/m4-wp2b-push-jobs`，從 main `34551ef` 開。

### 延後清理的紀錄（專案負責人 2026-12-08 13:39 決定）

核准的資料表沒有記錄「清理」工作的地方。專案負責人決定 `push_job` 加 `job_type` 欄位（`push`／`cleanup`）：清理也是一筆 `push_job`，與推送共用「同一目標同時只跑一個工作」的互斥、步驟紀錄與稽核。到期條件：這個綁定最後一次成功推送已超過 `push_cleanup_days` 天，而且之後沒有清理工作。

- 【判讀】`trigger` 多一個值 `schedule`（平台排程啟動，目前只有延後清理用）。計畫的欄位表只寫 `manual`／`retry`。
- 【判讀】「之後沒有清理工作」不看清理的結果：清理失敗或被拒絕，不會每天重試，要等下一次成功推送後才會再排。失敗會寫稽核 `cleanup.complete`（失敗）並留在推送紀錄。
- 清理工作的 `version_id` 是最後一次成功推送的版本；要保留的物件（新物件與前一版的物件）取自那次推送的結果。那次推送的結果裡兩個都沒有時拒絕（`cleanup_nothing_to_keep`）。

### 資料表（migration `0015`）

- `push_job`：依 WP-2 計畫第 2 節，加上 `job_type`（上一節）。`target_id`、`binding_id` 沒有外鍵，另存目標名稱、種類與服務的快照（W2-h）；`(certificate_id, tenant_id)` 與 `(version_id, certificate_id)` 是複合外鍵。同一目標 `queued`／`running` 的工作只能有一筆（partial unique index）。`status = 'done'` 時一定有 `outcome`（CHECK）。
- `push_job_step`：`job_id`、`seq`、步驟、開始與結束時間、`ok`、代碼、說明（最多 200 字）。刪除工作時一起刪除（目前沒有刪除功能）。
- 系統設定（`system_setting`，沒有新的 migration）：`push_retry_minutes`（預設 60，5～1440）、`push_cleanup_days`（預設 30，1～365）。

### `.env`

| 變數 | 預設 | 說明 |
| --- | --- | --- |
| `CRX_AGENT_DEVICE_NETWORKS` | 空 | 內建 crx-agent 可以連的設備網段（CIDR，逗號分隔）。**空值＝不允許連任何設備**（W2-f）。crx-dev 與實驗室設 `10.16.0.0/24,172.16.0.0/24`。網段內的位址仍然要通過平台的位址防護（loopback、link-local、平台的 Docker 網段等一律拒絕） |
| `CRX_AGENT_FAULT_INJECTION` | `false` | 故障注入（W1-e、W2-g）。開啟時 worker 啟動會寫 warning log。API 沒有故障注入的參數，只有 `lab` 測試直接呼叫 worker 的函式時能帶 |

worker 啟動時把設備網段寫進 log（沒有設定時寫「pushes are refused」），不寫任何機密。

### API

| 路徑 | 說明 |
| --- | --- |
| `POST /api/bindings/{id}/push` | 立即推送。`{"version_id": 可選}`，預設是憑證的目前版本（沒有時 422 `push_version_missing`；不是這張憑證的版本 422 `push_version_not_found`）。權限 `push.execute`（依目標的 Site）；讀不到 404，看得到但沒有權限 403。目標鎖定中 409 `target_locked`；已有排隊或執行中的工作 409 `push_in_progress`；其他不能開始的原因 422（`target_kind_unknown`、`target_credential_missing`、`binding_certificate_out_of_scope`、`push_version_expired`）。建立 `push_job`（`queued`）與稽核 `push.request` 在同一個交易，提交後才送進佇列；佇列連不上時把工作關閉（`rejected`，原因是佇列錯誤代碼）並回 503。回 202 與工作內容 |
| `GET /api/push-jobs` | 推送紀錄，依目標、綁定、憑證、結果、狀態（`status`）、工作類型篩選，新的在前，`limit`／`offset`。權限 `cert.read`，依工作的 Site 過濾 |
| `GET /api/push-jobs/{id}` | 單一工作，含步驟（`push_job_step`）與 agent 的結果（`ResultMessage`，不含機密） |
| `POST /api/targets/{id}/unlock` | `{"reason": 必填，最多 500 字}`。權限 `target.manage`（依目標的 Site）。沒有鎖定時 409 `target_not_locked`。稽核 `target.unlock` 記理由、鎖定原因（鍵名 `lock_cause`，因為含 `code` 的鍵名會被遮蔽）、造成鎖定的工作與時間 |

- W2-h：目標或綁定有排隊或執行中的工作時，刪除回 409 `push_in_progress`。推送紀錄在目標刪除後仍保留名稱快照。
- 讀取不稽核（M1a）。

### worker `push_run`

佇列裡只有工作編號與 trace id（M4-Q02，`app/push/queue.py`；`_job_id` 為 `push:<編號>`，30 分鐘沒被執行就丟棄）。worker（`app/push/run.py`）：

1. 鎖定工作列；不是 `queued` 就略過（不會重複執行）。改為 `running`。
2. 讀目標、綁定、版本，**再檢查一次**能不能開始（鎖定、設備種類、帳密、W2-b 憑證範圍、版本到期）；不行就記 `rejected` 與原因。經 `app/vault/target_credentials.py` 解密帳密，推送時再以 `open_cert_key(..., KeyUse.PUSH)` 解密私鑰，包成 `Secret` 放進工作訊息；解密用的暫存內容在訊息建好後清除。vault 無法使用時 `rejected`／`vault_unavailable`。
3. 經本機通道交給內建的 crx-agent（模式 A：同一個程序內，JSON，不經 Valkey）。agent 結束後清除訊息裡的機密。通道本身出錯時：推送記 `unconfirmed`／`agent_channel_error`（agent 可能已經改了設備，要人工確認），清理記 `failed_unchanged`（清理不會動到服務正在用的物件）。
4. 寫回：狀態 `done`、結果、原因代碼、推送前後實測的葉憑證指紋、agent 的結果與每個步驟；稽核 `push.complete`／`cleanup.complete`（系統執行者，成功或失敗都寫；原因代碼放在 `reason`）。
5. 綁定：`success`、`success_unverified_before`、`already_current` 時更新目前版本與實測指紋。【判讀】`written_unconfirmed`（已寫入並重新載入、但沒有確認位址可量測）只更新目前版本，不寫實測指紋。其他結果只在有推送後的實測值時更新實測指紋，目前版本不變。
6. `rollback_failed` 時鎖定目標（G-16）：`lock_code = rollback_failed`、`lock_job_id`。解除鎖定之前不能再推送。
7. 自動重試（W2-d）：第一次推送 `failed_unchanged`，原因是 `device_unreachable`、`device_timeout`、`device_api_error` 時，排定 `push_retry_minutes` 分鐘後重試一次（`next_retry_at`）。帳密錯、被拒絕、政策拒絕不重試；重試的那次失敗不再排。

內建 agent 的政策（`agent_policy`）：設備網段來自 `.env`，空值時所有位址都拒絕（W2-f）；網段內仍套用 `app.egress.aia.address_blocked`；允許的工作類型 `push`、`cleanup`；故障注入依 `.env`。尚未登記任何 Connector（WP-3 起），所以 crx-dev 上的推送目前都會在第 2 步被拒絕（`target_kind_unknown`）。

### 定期整理（`app/push/sweep.py`）

scheduler 每 5 分鐘送 `push_sweep`，每天 03:30（台北）送 `push_cleanup`，由 worker 執行：

- `running` 超過 30 分鐘：worker 遺失（W2-e）。推送記 `unconfirmed`／`worker_lost`，清理記 `failed_unchanged`／`worker_lost`，不重試；稽核 `push.complete`（失敗）。worker 之後若仍送回結果，會以實際結果覆寫並再寫一筆稽核。
- `queued` 超過 30 分鐘：沒有被執行（佇列已丟棄），記 `rejected`／`job_not_started`。
- 到期的重試：建立新工作（`trigger = retry`、`retry_of`、`attempt = 2`），稽核 `push.retry`。目標鎖定、已有工作、綁定或憑證已改等不能開始時，放棄這次重試並寫失敗稽核（原因代碼）。
- 延後清理：上面「延後清理的紀錄」的條件；建立工作（`trigger = schedule`），稽核 `cleanup.schedule`。目標鎖定或忙碌時當天略過，隔天再找。
- 每次最多處理 100 筆，鎖定時用 `SKIP LOCKED`，多個 worker 不會處理同一筆。

### Site 管理員看自己 Site 的稽核（W2-c，核心程式）

- `rbac.py`：Site 管理員加 `audit.read`。
- `routes/audit.py`：查詢與匯出的條件由 `tenant_filter` 改成 `site_filter(audit.read, tenant_id, site_id)`。客戶層級與平台層級的讀者結果不變；Site 管理員只看到自己 Site 的紀錄，沒有 Site 的紀錄（登入、帳號、客戶設定等）看不到。篩選選項（`/scopes`）的 Site 清單同樣過濾。
- 前端的稽核頁依 `audit.read` 顯示，Site 管理員登入後側欄會出現「稽核 Log」。

### 私鑰與帳密的解密呼叫者

`tests/test_cert_keys.py` 與 `tests/test_target_credentials.py` 的允許清單加上 `push/run.py`（需要人工審閱）。私鑰只在推送時以 `KeyUse.PUSH` 解密。

### 測試

- `tests/test_push_jobs.py`（內建 agent ＋ WP-1 的假 Connector ＋ 127.0.0.1 的 TLS「設備」）：成功（綁定的目前版本與實測指紋、步驟、`push.request` 與 `push.complete` 稽核用同一個 trace id、佇列只有工作編號與 trace id、帳密與私鑰不出現在結果／步驟／API 回應／稽核）；已回滾不更新綁定；回滾失敗鎖定目標、解除鎖定的權限（403／404／422）與稽核、解除後可再推送；通道錯誤記 `unconfirmed`；API 不接受故障注入參數、直接呼叫 worker 時故障注入被 agent 拒絕、不重複執行；版本不屬於這張憑證、互斥 409、W2-h 刪除 409、刪除後紀錄保留名稱；佇列連不上 503 並關閉工作；沒有帳密、設備種類未登記；推送紀錄的 Site 範圍（跨 Site、跨客戶 404，稽核人員 403，唯讀可讀不可推）；暫時性錯誤重試一次、永久性錯誤不重試、目標鎖定時放棄重試；遺失與沒有被執行的工作；延後清理（排程、只排一次、刪除更舊的物件、保留前一版）。
- `tests/test_push_units.py`：內建 agent 的政策（空值全拒、網段與位址防護、故障注入開關）、worker 啟動 log、物件短名稱、佇列內容、scheduler 佇列中斷、worker 登記的工作與時間。
- `tests/test_agent_cleanup.py`：agent 的清理工作。`tests/test_audit_query.py`：Site 管理員的稽核範圍（含匯出）。`tests/test_rbac.py`、`tests/test_config.py`、`tests/test_cli_and_migrations.py`（`0015` 往返；資料表與模型一致）。

### 已知限制

- 沒有任何 Connector（WP-3 起），crx-dev 上無法實際推送；端到端只在自動測試以假 Connector 驗證。
- 推送設定（重試分鐘數、清理天數）目前只能經 `PATCH /api/settings` 修改，畫面在 WP-4。
- 推送紀錄沒有刪除與保留期限（M7）。

### 合併與本機測試

- PR #48 由專案負責人 2026-12-08 14:31 合併（main `9ae93d5`）。
- crx-dev 本機同步測試（`crx-dev-m4-wp2b-check.sh`）2026-12-08 14:36 通過 15 項、失敗 0 項。worker 啟動 log 顯示尚未設定設備網段（推送一律拒絕），符合 W2-f；實驗室推送前要在 `deploy/.env` 設 `CRX_AGENT_DEVICE_NETWORKS` 並重建 worker。

## M4 實驗室設備與順序（2026-12-08）

- 實驗室設備（M4-Q10，專案負責人 2026-12-08 15:06 提供）：FG100F `172.16.0.254`（FortiOS v7.2.13，管理埠 9443）、PA-440 `172.16.0.9`（PAN-OS 11.1.10-h1，管理埠 9443；Palo Alto 屬 M5，不在 M4）、PVE249 `10.16.0.249`（Proxmox VE 9.1.5，埠 8006）。沒有 Ubuntu／AlmaLinux 主機。
- 順序（專案負責人 2026-12-08 15:13、15:24 決定）：先 WP-5 Proxmox VE，再 WP-4 畫面；WP-3 Linux 延後到有實驗室主機時。
- M4-Q15 單一憑證設備的回滾（2026-12-08 15:14 決定，依建議）：Proxmox VE 只有一個自訂憑證位置，換上新的就沒有舊物件可以綁回。回滾 = 重傳憑證庫裡與推送前實測指紋相同的版本；對不上任何版本時拒絕推送，除非使用者勾「接受無法回滾」（寫稽核）。推送前是 PVE 預設的 `pve-ssl.pem` 時，回滾 = 刪除自訂憑證（WP-5b 的 Connector）。
- M4-Q16 管理介面指紋釘選（2026-12-08 15:14 決定，依建議）：推送管理介面憑證的工作中，同時接受舊的釘選指紋與這次的新指紋；成功後改釘新指紋，回滾後維持舊的。
- AUTH-WP-5（2026-12-08 15:24，W5-a～W5-g 全依建議）：計畫見外部檔案 `WP-5-Plan.md`；拆成 WP-5a（本節下一章）與 WP-5b（PVE Connector）。

## M4 WP-5a：管理介面指紋釘選與重傳回滾（2026-12-08）

範圍：WP-5 的第一個 PR，依 AUTH-WP-5。分支 `feat/m4-wp5a-pins-rollback`，從 main `9ae93d5` 開。沒有任何設備也能完整測試；PVE Connector 在 WP-5b。

### 工作協定 v1 擴充（核心程式，舊欄位不變，相容）

| 位置 | 欄位 | 說明 |
| --- | --- | --- |
| `TargetSpec` | `tls_pins`（最多 11 個） | 管理介面可接受的葉憑證指紋（M4-Q16）。推送到管理介面服務時，中控台加上這次的新指紋 |
| `PushPayload` | `rollback_material`（可選） | 單一憑證設備回滾用的舊版本（含私鑰，`Secret`，工作結束時清除） |
| `PushPayload` | `accept_no_rollback`（預設 false） | 使用者接受無法回滾 |
| `TargetInfo`（`app/connectors/base.py`） | `tls_pins` | 交給 Connector 的釘選指紋。連 TLS API 的 Connector 要在送出帳密之前比對，不符時 `device_trust_failed`；空的＝什麼都不信任 |

Connector 介面的方法沒有增減（M4-Q01）。`app/connectors/base.py` 另加常數 `ROLLBACK_DETAIL`／`ROLLBACK_REUPLOAD`：Connector 讀回綁定時，在 `DeviceBinding.details` 標記「這個物件無法再綁回」。

### crx-agent（核心程式：回滾邏輯）

- 讀回的綁定有 `ROLLBACK_REUPLOAD` 標記時：`rollback_material` 的指紋等於推送前讀回的指紋，才當成回滾用的版本；否則在上傳之前拒絕（`rejected`／`rollback_unavailable`），除非 `accept_no_rollback`（結果加警告 `rollback_unavailable`）。
- 回滾時不呼叫 Connector 的 `rollback()`，改用 `upload()`＋`bind()`＋`commit()` 重傳舊版本，再做回滾確認。接受無法回滾而推送後確認失敗時，回滾步驟記 `rollback_unavailable`，結果依回滾確認判定（通常是 `rollback_failed`，目標鎖定）。
- 【判讀】計畫寫的觸發方式是「Connector 的 `rollback()` 回 `device_unsupported` 時改重傳」。實作改成由 `read_binding()` 的標記觸發：要在**推送之前**就知道能不能回滾，才能做到「對不上時拒絕推送」；等到 `rollback()` 失敗才知道已經太晚。

### 設備定義（`app/connectors/devices.py`）

- `management_service`：管理介面本身使用的服務（PVE 是 `management`）。推送到這個服務時套用 M4-Q16。`GET /api/device-kinds` 一併回傳。
- `rollback_by_reupload`：單一憑證設備。只有這種設備 worker 才會解密第二把私鑰（回滾用的版本），其他設備不多解密。

### worker

- 工作訊息的 `tls_pins` = 目標目前的釘選；推送到管理介面服務時加上新版本的指紋。
- 回滾用的版本：依綁定上次實測的指紋（`binding.observed_fingerprint`），在同一客戶、這個 Site 可用的憑證（W2-b）中找相同指紋的版本，綁定的憑證優先；私鑰以 `KeyUse.PUSH` 解密。上次實測的就是這次要推的版本時不附。agent 會再比對推送前實際讀回的指紋。
- 推送結束後的釘選（只在管理介面服務）：`success`、`success_unverified_before`、`already_current` → 只釘新指紋；`rolled_back`、`failed_unchanged`、`rejected` → 不變；【判讀】`rollback_failed`、`failed_not_rolled_back`、`unconfirmed`、`written_unconfirmed` → 舊的加上新的（設備可能送其中任一張，保留兩個才連得回去；計畫只寫了 `rollback_failed`），超過 10 個時保留最新的 10 個。有變更時寫在 `push.complete` 稽核的 `tls_pins`（舊、新）。
- `push_job.accept_no_rollback`（migration `0016`）：自動重試沿用原工作的選擇。`push.request` 與 `push.complete` 稽核在勾選時記 `accept_no_rollback: true`。

### API

| 路徑 | 說明 |
| --- | --- |
| `POST /api/bindings/{id}/push` | 多一個參數 `accept_no_rollback`（預設 false）。回應的工作內容多 `accept_no_rollback` |
| `POST /api/targets/{id}/pins/fetch` | 由 worker 讀出管理介面目前的憑證（`app/probe` 一次 TLS 握手，不送 HTTP 與帳密），回每個位址的指紋、主旨、簽發者、到期日。位址要通過內建 agent 的政策（`CRX_AGENT_DEVICE_NETWORKS` 與位址防護），不通過的位址結果是 `egress_not_allowed`。不寫入釘選。權限 `target.manage`；會連到設備，所以寫稽核 `target.pins_fetch`（讀到的指紋） |
| `PUT /api/targets/{id}/pins` | `{"pins": [...]}` 最多 10 個，接受大寫與冒號分隔，重複的去掉；空清單＝全部移除。權限 `target.manage`；有排隊或執行中的工作時 409 `push_in_progress`（工作結束時會改釘選）。稽核 `target.pins_update`（舊、新） |

讀不到的目標 404，看得到但沒有 `target.manage` 403，兩者都寫失敗稽核。

【判讀】讀取指紋放在 worker（計畫 3.3 的寫法），不經工作協定：只是一次唯讀握手，與檢測相同；M5 有遠端 agent 時，要再決定這一步是否改由負責該設備的 agent 執行。

### 測試

- `tests/test_agent_reupload.py`：沒有對得上的舊版本時拒絕且沒有上傳；成功時舊版本不使用、私鑰清除；推送後確認失敗時以重傳回滾成功、不呼叫 Connector 的 `rollback()`；接受無法回滾的成功（警告）與失敗（`rollback_failed`）；釘選指紋交給 Connector。
- `tests/test_push_pins_rollback.py`（內建 agent ＋假 Connector 的單一憑證模式）：沒有舊版本時拒絕、勾選後成功（稽核）；第二次推送失敗時重傳第一次的版本回滾；不需要舊版本的設備不解密第二把私鑰；釘選依結果更新（成功、已回滾、各種結果的對照）；其他服務不動釘選；讀取與設定釘選（格式、去重、上限、稽核）；讀取指紋遵守 agent 政策、佇列連不上 503；權限與範圍（403／404 與失敗稽核）；工作進行中 409。
- `tests/agent_fixtures.py`：假 Connector 加單一憑證模式；`bind_wrong` 改成每個推送只有第一次綁定出錯（重傳回滾的綁定要成功）。
- `tests/test_cli_and_migrations.py`：`0016` 往返；資料表與模型一致。

### 已知限制

- 沒有 Connector 真的比對 `tls_pins`：WP-5b 的 PVE Connector 起才用到。
- 變更管理主機或 IP 仍不會清除釘選的指紋（WP-2a 已記錄）；換了設備時用上面兩個 API 重設。
- 畫面（讀取並確認指紋、立即推送的「接受無法回滾」）在 WP-4。

### 合併與本機測試

- PR #49 由專案負責人 2026-12-08 18:01 合併（main `56cfaa1`）。
- crx-dev 本機同步測試（`crx-dev-m4-wp5a-check.sh`）2026-12-08 18:05 通過 14 項、失敗 0 項（migration `0015 -> 0016`、WP-5a 相關測試 93 項、worker 登記 `target_pins_fetch`、釘選 API 的 404／422 與失敗稽核）。worker 仍顯示尚未設定設備網段。

## M4 WP-5b：Proxmox VE Connector（2026-12-08）

範圍：WP-5 的第二個 PR，依 AUTH-WP-5（2026-12-08 15:24，W5-a～W5-g 全依建議）。分支 `feat/m4-wp5b-proxmox`，從 main `56cfaa1` 開。實驗室節點 PVE249 的節點名稱是 `PVE249`（專案負責人 2026-12-08 18:05 提供）。說明檔：`docs/connectors/proxmox.md`。

### 程式

- `app/connectors/proxmox.py`：設備定義 `proxmox`（參數 `node`；帳密 `token_id`、`token_secret`；預設埠 8006；服務 `management`；Postcheck 第一次等 5 秒、之後 5／10／20／40 秒；`management_service = management`；`rollback_by_reupload`）與 `ProxmoxConnector`。方法對照照 WP-5 計畫 3.2（讀回 `certificates/info`、上傳 `certificates/custom` `force=1 restart=0`、綁定＝重新載入 pveproxy、回滾＝刪除自訂憑證＋重新載入、清理不做事）。
- 指紋釘選（W5-h）：`PinnedTransport`。httpx 在 TLS 握手與送出請求之間沒有掛鉤，所以把它的連線池換成網路層會檢查的版本：握手完成、**送出任何 HTTP 內容之前**比對葉憑證的 SHA-256，不在 `tls_pins` 就關閉連線（`device_trust_failed`）；沒有釘選時不連線。連線只連 `TargetInfo.address`，URL 保留主機名稱給 SNI 與 Host。不驗證憑證鏈（釘選取代驗證；管理介面多半是自簽或私有 CA）。
- 登記：`default_devices()` 回 `proxmox`；新的 `default_connectors()` 給 worker 內建的 agent。`GET /api/device-kinds` 從此有 `proxmox`。

### 與計畫的差異【判讀】

- `upload` 回傳的物件名稱是 `pveproxy-ssl.pem`，不是 `<憑證簡稱>-<到期日>`：PVE 只有一個位置，與 `read_binding` 讀回的名稱一致，延後清理的「服務仍在用保留的物件」檢查才會通過（清理本身不刪任何東西）。版本名稱放在物件的 `details.version`。這是 Connector 規則「上傳不覆蓋既有物件」在單一憑證設備上的例外，回滾由 M4-Q15 的重傳處理。
- `bind` 送出重新載入後不等 PVE 的背景工作結束：pveproxy 重新載入時 API 本身也在換憑證，輪詢工作狀態反而容易連線失敗；結果由推送後確認判斷（第一次等 5 秒）。
- `services()` 不連設備，固定回 `management`。
- 重新載入服務需要 `/nodes/<節點>` 的 `Sys.Modify`，所以權限路徑維持 `/nodes/<節點>`，不縮到 `/nodes/<節點>/certificates`（W5-a 寫的「若已支援就縮」只適用憑證 API）。
- 自動測試的假節點是依 PVE 文件與原始碼寫的（`tests/proxmox_fake.py`），不是錄下的實機回應；`.claude/rules/connectors.md` 要求的錄製資料在實機測試後補（**Planned**）。

### 測試

- `tests/test_proxmox_connector.py`（假節點，HTTPS、Token 驗證、換檔後要重新載入才換憑證）：登記與設備定義；參數與帳密格式（Token secret 只允許英數與 `-`，避免標頭注入）；讀回節點憑證與自訂憑證（後者標記重傳回滾）；上傳只寫檔、綁定才換、不送自簽根；刪除自訂憑證回滾；指紋不符或沒有釘選時節點收不到任何請求；錯誤對照（Token 錯、帳密格式、節點名稱、節點不在叢集、連不上、403）且錯誤不含 Token；經 agent 的四種情境（成功、已回滾、回滾失敗、推送前連不到）、重新載入沒生效時回滾、以重傳回滾、沒有舊版本時拒絕與接受無法回滾。
- `tests/test_push_proxmox.py`：經 API 建 `proxmox` 目標、Token 存進 vault、沒有釘選時 `device_trust_failed` 且節點收不到請求、讀取並釘選指紋、worker 推送成功後釘選改成新指紋、再推送為 `already_current`、稽核不含 Token。
- `tests/test_proxmox_lab.py`（`@pytest.mark.lab`，只在專案負責人要求時執行）：讀 `lab/inventory.yaml`（格式 `lab/inventory.example.yaml`），位址必須在實驗室網段；7 個步驟見 `docs/connectors/proxmox.md`。
- `tests/test_device_definitions.py`、`tests/test_targets_api.py`：預設登記從「沒有設備」改為 `proxmox`。

### 已知限制

- 尚未實機驗證；API 路徑在 PVE249 跑過 lab 測試才算數（connectors.md）。
- `PinnedTransport` 依賴 httpx 0.28／httpcore 1.x 的內部結構（取代 `_pool`）；升級 httpx 時釘選測試會先失敗。
- 私鑰以 PEM 經表單送出，HTTP 函式庫內部有無法覆寫的副本。
- 畫面在 WP-4。

### 合併與本機測試

- PR #50 由專案負責人 2026-12-08 20:43 合併（main `b5ffccc`）。
- CI 的 gitleaks 一度失敗：`private-key` 規則把 `tests/test_proxmox_connector.py` 手動組 PEM 的標頭字串當成私鑰（commit `b776fbd`，第 167 行；金鑰是測試執行時產生的，原始碼沒有金鑰內容）。修正：測試改用 cryptography 序列化金鑰；已推送的那個 commit 依專案負責人 2026-12-08 18:38 的核准，在 `.gitleaksignore` 加入這一筆精確指紋（與 PR #19 同樣做法）。
- crx-dev 實測（`crx-dev-m4-wp5b-check.sh`）2026-12-08 20:53：10 項全部通過（pytest 52 passed；lab 測試可收集 7 個、未執行；`GET /api/device-kinds` 有 `proxmox`；節點名稱不合法回 422 且寫失敗稽核）。資訊項：worker 容器連得到 PVE249 `10.16.0.249:8006`，TLS 握手成功（只握手、不送請求）。實機 lab 測試尚未執行。

## M4 WP-4：推送畫面（2026-12-08）

範圍：依 AUTH-WP-4（專案負責人 2026-12-08 20:55「依建議核准」）。計畫 `WP-4-Plan.md`（專案檔案 `m4/`）。拆成 WP-4a 推送目標與綁定（分支 `feat/m4-wp4a-targets-ui`）、WP-4b 推送與紀錄（分支 `feat/m4-wp4b-push-ui`）。後端 API 在 WP-2、WP-5a 已完成，WP-4a 只改前端。

### 決定

| 編號 | 決定 |
| --- | --- |
| M4-Q06（Q-05）「已回滾」的顏色 | 依 D-1 用 DS v1.3：已回滾 = 桃紅 `expired`。成功、已是新憑證、成功（推送前不可達）= 綠 `valid`；未確認、已寫入未確認 = 橘 `urgent`；推送失敗（未變更）、失敗未回滾、回滾失敗 = 紅 `critical`；排隊中、執行中 = `running`（WP-4b 實作） |
| M4-Q07（Q-08）影響範圍圖 | 放 M4（WP-4b），只做「憑證 → 綁定 → 目標 → Site → 客戶」，在憑證明細；設備反查與換證用的圖留 M7 |
| W4-a 選單 | 新群組「推送」放在「憑證」下方：推送目標（4a）、推送紀錄（4b） |
| W4-b 權限 | 看目標、綁定、推送紀錄：`cert.read`（與 API 一致）；新增、修改、帳密、釘選、解除鎖定：`target.manage`；立即推送：`push.execute` |
| W4-c 拆分 | 4a、4b 兩個 PR |
| W4-d 釘選 | 不自動釘選：讀取後顯示指紋，由人與設備畫面比對後按「釘選這個指紋」；也可手動貼上（2026-12-31 起只有第一次由人釘選，見「M5 WP-4t」） |
| W4-e 參數與帳密表單 | 依 `GET /api/device-kinds` 回傳的 JSON Schema 產生；新增設備不必改前端 |
| W4-f「接受無法回滾」 | 推送對話框一律顯示勾選框（預設不勾）；被 `rollback_unavailable` 拒絕時，工作明細提示可勾選後重推（WP-4b） |
| W4-g 進行中的更新 | 工作明細每 3 秒輪詢，只在排隊中／執行中（WP-4b） |
| W4-h 按鈕 | 「立即推送」用主要按鈕；表格內用 `tableButton()`；不新增 secondary／text／quaternary 按鈕（D5 過渡期） |

### WP-4a 內容

- 選單「推送 → 推送目標」（`/push/targets`）與目標明細（`/push/targets/:id`）。
- 清單：名稱、種類、客戶／Site、管理位址、狀態（可推送／已鎖定／尚未設定完成：缺帳密或指紋）、綁定數；依 Site、種類篩選。
- 新增／修改目標（`TargetDialog`）：種類建立後不能改；參數欄位依設備定義產生（`DeviceFormFields`、`composables/targets.ts`）。前端的格式檢查只是提示，以 API 的 422 為準，422 列出的欄位標在表單上。
- 設備帳密（`CredentialDialog`）：只能寫入；每次開啟都是空白，送出或關閉後清空輸入；畫面只顯示「已設定（時間）」。
- 管理介面指紋（`TargetPinsCard`，只在有管理 API 的種類顯示）：讀取目前指紋（`POST …/pins/fetch`，顯示主體、簽發者、到期日供比對）、釘選、手動加入、移除（最後一個指紋移除前特別提示）；最多 10 個，超過時去掉最舊的。
- 鎖定：明細頁上方紅色提示（原因、時間）與「解除鎖定」（必填理由）。
- 綁定：新增（服務、憑證、確認位址）、修改、刪除；憑證只列同客戶且全客戶共用或開放給該 Site 的（W2-b，API 會再檢查）。
- 憑證明細新增「綁定」區塊（`CertificateBindingsCard`）：綁在哪些目標、目前版本、設備上的憑證與確認時間，可點到目標。
- 稽核 Log 的分類加「推送目標」「綁定」「推送」，動作名稱有中文。
- 前端權限加 `target.manage`（後端 WP-2a 已有）。

### 與計畫的差異【判讀】

- 計畫寫憑證明細「綁定」**頁籤**；憑證明細目前是上下排列的卡片、沒有頁籤，所以做成一個卡片，放在「版本」下面。
- 參數表單元件命名為 `DeviceFormFields`：若叫 `SchemaFields`，會與同檔案匯入的函式 `schemaFields` 衝突（Vue 會先把 `<schema-fields>` 解析成函式），lint 也因此報錯。

### 測試

- `src/composables/targets.spec.ts`：JSON Schema 轉表單欄位（字串、整數、開關、選單、機密欄位）、帳密不回填、格式／長度／範圍檢查、送出時去空白與略過空值、送出後清空、指紋格式（冒號、大小寫、空白）、釘選去重與上限、目標狀態。
- `src/views/pages.spec.ts`：新頁面加入每頁掛載測試（模擬 API 加目標、綁定、設備種類；目標設為已鎖定，鎖定提示與按鈕也會被檢查）；表格清單加 `targets`、`target_pins`、`target_bindings`、`certificate_bindings`；權限清單加 `target.manage`。按鈕規則未修改。

### 已知限制

- 綁定對話框一次最多列出該客戶 200 張憑證（API 的分頁上限），依名稱排序，可在選單中搜尋。
- 「讀取目前指紋」在 `CRX_AGENT_DEVICE_NETWORKS` 未設定時會回「不允許連線」，畫面有說明。
- 畫面未經實機操作驗證；PR 附手動檢查清單。

### WP-4a 合併與本機測試

- PR #51 由專案負責人 2026-12-08 22:01 合併（main `323fee7`）。
- crx-dev 實測（`crx-dev-m4-wp4a-check.sh`）2026-12-08 22:07：8 項中 7 項通過；未通過的「前端單元測試」是腳本把 `npm ci`／vitest 的輸出藏起來、判斷不到結果（腳本的錯）。診斷（22:09）：crx-dev 的 Node v24.22.3，`npm ci` 成功，vitest 308 項通過。腳本修正後 22:11 重跑：8 項全部通過（腳本顯示的「預期 9」是計數寫錯，已改為基本 7 項、有 npm 時加 1）。
- PR 說明的 13 項手動畫面檢查，尚未回報結果。

### WP-4b 內容

- 選單「推送 → 推送紀錄」（`/push/jobs`）：推送與清理工作的清單（伺服器端分頁），可依結果、狀態、類型篩選；欄位：建立時間、結果、推送目標、服務、憑證、版本、類型、觸發方式（預設隱藏）、原因、結束時間（預設隱藏）。表格元件 `PushJobsTable` 也用在目標明細與憑證明細的「推送紀錄」區塊（各自只列該目標／該憑證的工作）。
- 工作明細（`/push/jobs/:id`）：結果、原因、目標（種類・服務）、憑證與版本、類型・觸發方式・第幾次、重試自／下次重試、是否接受無法回滾、推送前後的指紋、警告、建立／開始／結束時間，以及步驟時間軸（每一步的開始時間、秒數、成功／失敗與原因）。排隊中或執行中時每 3 秒重新讀取，結束或離開頁面就停止（W4-g）。
- 結果顏色（M4-Q06）：`composables/pushJobs.ts` 的 `OUTCOME_LEVEL` 依上表對應 `StatusBadge`；排隊中、執行中用 `running`。
- 回滾失敗：明細頁上方紅色提示「目標已鎖定」與「前往推送目標」（解除鎖定在 WP-4a 的目標頁）。
- 被 `rollback_unavailable` 拒絕（結果「未執行」、原因 `rollback_unavailable`、且當時沒有接受無法回滾）：明細頁提示原因，有 `push.execute` 的人可按「接受無法回滾並重新推送」，開啟推送對話框且勾選框已預先勾好（W4-f）。
- 立即推送（`PushDialog`）：在目標明細與憑證明細的綁定表格內（`tableButton()`，W4-h）；只有 `push.execute` 的人看得到，目標鎖定時目標頁不顯示。對話框選版本（預設目前版本，列出到期日）、「接受無法回滾」勾選框一律顯示、預設不勾，勾選時顯示警告；送出後前往新工作的明細頁。拒絕原因（目標鎖定、缺帳密、版本過期、已有工作等）用 API 的錯誤碼顯示中文。
- 影響範圍圖（M4-Q07，`ImpactTree`）：憑證明細的「綁定」區塊上方，以樹狀列出 憑證 → 客戶 → Site → 推送目標・服務，每個綁定標示「目前版本／舊版本／尚未推送」，並顯示 Site、目標、綁定的數量。
- 後端：`PushJobOut` 加 `certificate_name` 與 `version_no`（清單一次查詢補齊，不逐筆查詢；只讀，查詢範圍不變），供清單與明細顯示。
- 稽核 Log 分類加「清理舊憑證」（`cleanup.`），動作 `cleanup.complete`、`cleanup.schedule` 有中文。

### WP-4b 與計畫的差異【判讀】

- 計畫寫 `PushJobOut` 補 `version_label`；版本在系統中只有編號，所以補 `version_no`，畫面顯示「第 N 版」。
- M4-Q07 的文字是「憑證 → 綁定 → 目標 → Site → 客戶」。一張憑證只屬於一個客戶，畫面上改由大到小排列「憑證 → 客戶 → Site → 目標・服務（即綁定）」，內容相同、較好閱讀。
- 影響範圍圖中「舊版本」「尚未推送」用中性灰色徽章（`unknown`），「目前版本」用綠色；DS 沒有這兩種狀態的顏色，不自行指定新顏色。
- 推送紀錄的「原因」欄顯示錯誤碼的中文；沒有對應中文的錯誤碼照原樣顯示。

### WP-4b 測試

- `src/composables/pushJobs.spec.ts`：結果顏色對應（每個 outcome 都有顏色）、排隊／執行中才輪詢、何時提供「接受無法回滾並重新推送」、步驟秒數、警告取出、綁定狀態（目前／舊版／尚未推送）、影響範圍依客戶與 Site 分組。
- `src/views/pages.spec.ts`：推送紀錄與工作明細加入每頁掛載測試（模擬 API 加推送工作清單與明細；工作設為回滾失敗、含步驟與警告，鎖定提示也會被檢查）；表格清單加 `push_jobs`。按鈕規則未修改。
- 後端 `tests/test_push_jobs.py`：清單與明細回傳 `certificate_name`、`version_no`。

### WP-4b 已知限制

- 推送紀錄只在工作明細頁自動更新；清單頁需要重新整理或換頁。
- 推送紀錄的篩選與頁碼沒有記在網址（其他清單用 `useListQuery`）；從明細回上一頁時回到第一頁、篩選清空。
- 畫面未經實機操作驗證；PR 附手動檢查清單。實機推送需要先完成 PVE249 的 lab 設定（API token、`lab/inventory.yaml`、`CRX_AGENT_DEVICE_NETWORKS`）。

### WP-4b 合併與本機測試

- PR #52 由專案負責人 2026-12-09 00:45 合併（main `070830a`）。
- crx-dev 實測（`crx-dev-m4-wp4b-check.sh`）2026-12-09 01:00：9 項全部通過（pytest 25 項、vitest 319 項；crx-dev 上還沒有推送工作）。

## M4 WP-4c：綁定的 SSL Check 與帳密識別欄位（2026-12-09）

起因：專案負責人 2026-12-09 的 WP-4a 手動檢查。選單與稽核項目（中文名稱）確認正常。09:06 對 PVE249 實際推送（憑證 nkdig），結果「已寫入，未能確認」：綁定的確認位址空白，WP-4a 畫面說明寫「空白時用目標的管理位址」，但後端沒有這個預設，所以沒有推送前後確認，也不會回滾。WP-4c 修正這個不一致，並處理同一次檢查提出的其他項目。計畫 `WP-4c-Plan.md`；AUTH-WP-4c 與 AUTH-WP-7 2026-12-09 11:05 核准（「依建議核准」，C-1～C-3、R-a～R-g 依建議）。

### 決定（專案負責人，2026-12-09）

| 編號 | 決定 | 時間 |
| --- | --- | --- |
| F-1 | 帳密的識別欄位（PVE 的 Token ID）另存明文、顯示並預填；機密欄位（Token Secret）仍只寫不讀 | 10:32 |
| F-2 | 刪除綁定時可勾選「也從設備移除憑證」，在 M4 做（WP-7；原建議留到 M7，未採用） | 10:32 |
| F-3 | 「確認位址」改名「SSL Check 位址」 | 10:55 |
| F-4 | SSL Check 位址留空：管理服務用目標的 主機／登錄 IP：埠，做推送前後確認與回滾；其他服務不確認，狀態顯示「未設定」 | 11:02 |
| F-5 | 綁定清單加「SSL Check 狀態」欄 | 11:02 |
| F-6 | 綁定加動作「立即 SSL Check」 | 11:03 |
| C-1 | 立即 SSL Check 由 worker 連線，套用 crx-agent 的位址規則（與 WP-5a「讀取目前指紋」相同）；M5 有遠端 agent 時改由該目標的 agent 執行 | 11:05 |
| C-2 | 立即 SSL Check 需要 `push.execute`；只有 `cert.read` 的人只看狀態 | 11:05 |
| C-3 | 已存在的帳密不回填識別欄位（API 不解密帳密），畫面提示重新設定一次後顯示 | 11:05 |

說明（專案負責人與 Claude 的討論，10:40～11:00）：一個設備定義有多個服務（例如 FortiGate 的管理介面／SSL VPN），每個服務一個綁定，各自的 SSL Check 位址是「這個服務對外出示憑證的位址」；推送一律經設備的管理 API。「主機」是連線名稱與 SNI，「登錄 IP」只在主機是網域名稱時用來指定連線 IP、不查 DNS。

### 內容

- SSL Check 位址預設（F-4，**核心程式：影響回滾是否執行**）：`app/push/check_address.py` 的 `check_address()`，綁定有填就用填的；沒填且服務是設備定義的 `management_service`，用 `target_address()`（`主機:埠`、有登錄 IP 時 `主機@IP:埠`、IPv6 加方括號）；其他服務為空，推送結果維持 `written_unconfirmed`。`app/push/run.py` 組工作時用它填 `PushPayload.confirm`。
- migration `0017`：`binding.check_result`（最近一次檢查的結果代碼，最長 64）、`binding.checked_at`、`target.credential_public`（JSONB，可為空）。
- SSL Check 狀態（F-5）：`BindingOut` 加 `check_address`（實際使用的位址，未設定為空）、`check_state`、`check_result`、`checked_at`。狀態：
  - `not_set` 未設定（灰）：沒有位址。
  - `unreachable` 連不到（橘）：最近一次檢查失敗，且晚於最近一次量到的指紋（或從沒量到過）；徽章顯示原因。
  - `not_checked` 尚未檢查（灰）：沒有量測紀錄。
  - `match` 一致（綠）：量到的就是目前版本。
  - `older` 舊版本（黃）：量到的是這張憑證的其他版本。
  - `mismatch` 不一致（紅）：量到的不是這張憑證的任何版本。
  清單一次查出各憑證的版本指紋（兩個查詢），不逐筆查詢。推送量到指紋時也更新 `check_result=ok` 與 `checked_at`。
- 立即 SSL Check（F-6、C-1、C-2）：`POST /api/bindings/{id}/check`，worker 的 arq 工作 `binding_check`（`app/push/binding_check.py`）依 crx-agent 的位址規則（`CRX_AGENT_DEVICE_NETWORKS` 與平台位址防護）做一次唯讀 TLS 握手，不送帳密、不動設備。成功時更新實測指紋與時間；失敗時只更新 `check_result`／`checked_at`，保留上次量到的指紋。
  - 權限 `push.execute`；範圍外 404，沒有該 Site 權限 403；沒有位址 422 `binding_check_not_set`；同一綁定 30 秒內 429 `binding_check_too_soon`；有推送工作排隊或執行中 409 `push_in_progress`；worker 沒回應 503。
  - 稽核 `binding.check`（成功、失敗都寫）：目標、服務、位址、結果代碼、指紋。
- 帳密識別欄位（F-1、C-3，**vault 呼叫端，供人工審閱**）：`app/connectors/devices.py` 的 `credential_public()` 取出設備定義帳密模型中不是 `SecretStr` 的欄位；`PUT /api/targets/{id}/credential` 加密整組帳密（不變），另把這些欄位存進 `target.credential_public`。`TargetOut` 回傳 `credential_public`；稽核 `target.credential_update` 只記欄位名稱（`public_fields`），不記值。
- 主機與登錄 IP：主機是 IP 時，後端把登錄 IP 存成空（新增時仍先驗證格式），畫面隱藏登錄 IP 欄位。
- 畫面：綁定對話框「SSL Check 位址」與依服務不同的說明（管理服務顯示留空時會用的位址）；兩個綁定表格（目標頁、憑證明細）加「SSL Check 狀態」欄（滑鼠停留顯示檢查時間）與「SSL Check 位址」欄（留空時顯示實際位址或「未設定」），操作欄加「SSL Check」（`tableButton()`，有 `push.execute` 且有位址時顯示）；帳密卡片顯示識別欄位，舊帳密顯示重新設定的提示；更換帳密時預填識別欄位；推送紀錄的錯誤碼說明改用「SSL Check 位址」；稽核動作 `binding.check` 有中文。

### 與計畫的差異【判讀】

- 計畫寫立即 SSL Check「排一個 worker 工作、畫面幾秒內自動重新讀取」。實作改為 API 等 worker 回覆（最多約 20 秒），與「讀取目前指紋」相同，畫面直接拿到結果、不需輪詢；不建 `push_job`，也不佔推送的互斥鎖。
- 計畫列 5 種狀態；加了第 6 種「舊版本」（量到的是同一張憑證的其他版本，例如推送前或回滾後），用 DS 的 `soon`（黃）。不加則會顯示成紅色「不一致」，與「設備上是別張憑證」無法區分。
- 計畫寫「未設定時按鈕停用並提示」；`tableButton()` 沒有停用狀態，改為不顯示按鈕，狀態欄顯示「未設定」。
- 多個 IP 出示不同憑證時，結果代碼為 `mixed`（連不到的一種），不更新指紋。

### 測試

- `tests/test_binding_check.py`（10 項）：管理服務留空會做前後確認（`success`、前後指紋）且狀態為一致；管理服務留空、設備沒換憑證時回滾；其他服務留空是未設定、立即檢查回 422 並寫失敗稽核；立即檢查量測、稽核、30 秒內 429、推送後一致；連不到時保留上次指紋；位址規則擋下時回 `egress_not_allowed`；權限與範圍（唯讀 403、其他租戶 404、其他 Site 404）；識別欄位只存非機密欄位、稽核只記名稱；主機是 IP 時不存登錄 IP；位址格式（含 IPv6）。
- `tests/test_cli_and_migrations.py`：`0017` 升級與降級往返。`tests/test_targets_api.py`：修改主機的測試改用網域名稱（主機是 IP 時登錄 IP 會清空）。
- 前端 `src/composables/bindingCheck.spec.ts`：狀態顏色、何時可立即檢查、哪些服務用目標位址、位址格式與後端一致、更新單一綁定；`isIpLiteral`。`pages.spec.ts` 的模擬綁定與目標加新欄位。按鈕規則未修改。

### 已知限制

- 不做定期自動 SSL Check（屬 M6 監控）；狀態只在推送與按「SSL Check」時更新。
- 已存在的帳密看不到識別欄位，要重新設定一次。
- 非管理服務的「未設定」綁定推送後仍是 `written_unconfirmed`，請在綁定填 SSL Check 位址。
- 畫面未經實機操作驗證；PR 附手動檢查清單。

### WP-4c 合併與本機測試

- PR #53 由專案負責人 2026-12-09 11:27 合併（main `7346489`）。
- crx-dev 實測（`crx-dev-m4-wp4c-check.sh`）2026-12-09 16:26：9 項全部通過（migration 0016 → 0017、pytest 34 項、vitest 332 項、前端新版、`credential_public`、檢查不存在的綁定回 404）。crx-dev 當時沒有綁定，所以「立即 SSL Check」的選用步驟略過；腳本顯示的「預期 10」是計數寫錯（基本 8 項、有 npm 加 1）。

## M4 WP-7：刪除綁定時從設備移除憑證（2026-12-09）

專案負責人 2026-12-09 10:32 決定「M4 就加勾選框」（F-2；原建議留到 M7，未採用）。計畫 `WP-4c-Plan.md` 的 PR 2；AUTH-WP-7 2026-12-09 11:05 核准（R-a～R-g 依建議）。

### 決定（AUTH-WP-7）

| 編號 | 決定 |
| --- | --- |
| R-a | 不改 Connector 介面。設備定義為每個服務登記「出廠預設物件」（`DeviceDefinition.factory_objects`；PVE 管理介面 = `pve-ssl.pem`）。移除 = 呼叫既有的 `rollback()` 綁回出廠預設，再 `cleanup()`。沒有登記的服務不提供勾選框 |
| R-b | 勾選時排一個新類型的工作 `remove`（與推送共用同一目標一次一個工作、步驟、稽核）；設備移除成功後才刪除綁定，失敗時綁定保留 |
| R-c | 有 SSL Check 位址（或管理服務的預設）時，確認站台已不出示這張憑證才算成功；失敗不回滾，結果「無法確認」由人判斷 |
| R-d | PVE 管理介面移除後指紋改變：不自動釘選新指紋，目標變成「缺指紋」，由人重新讀取比對後釘選（2026-12-31 由「M5 WP-4t」取代：自動改釘） |
| R-e | 需要 `target.manage` 與 `push.execute` |
| R-f | 稽核：工作記 `push.request`／`push.complete`（`job_type=remove`）；刪除綁定記 `binding.delete` 與 `remove_from_device` |
| R-g | PVE lab 步驟（推送 → 移除 → 確認回到 pve-ssl）只在專案負責人要求時執行 |

### 內容

- 工作協定（版本仍為 1，舊欄位不變）：`JobType.REMOVE`、`RemovePayload`（目標、服務、SSL Check 位址、這張憑證所有版本的指紋、出廠預設物件、推送後確認的等待設定）、`RemoveJobMessage`；`Step.REMOVE`；`CheckRecord.absent`（移除時「不應再出示」的指紋）。
- crx-agent `Agent.run_remove`（**核心程式：設備變更流程**）：
  1. 政策檢查（工作類型、管理位址、SSL Check 位址都在允許的網段）。
  2. 推送前確認（有位址時）：TLS 握手，記下目前出示的憑證。
  3. 讀取設備目前的設定：已經是出廠預設 → 成功（`remove_already_default`），不動設備；設備回報（或 SSL Check 量到）的憑證不是這張憑證的任何版本 → 拒絕（`remove_not_ours`），不動設備；兩者都量不到 → 繼續，加警告 `remove_unverified_before`。
  4. 以 `rollback()` 綁回出廠預設。失敗時再讀一次設定：沒變 → `failed_unchanged`，變了或讀不到 → `unconfirmed`。
  5. 推送後確認（有位址時）：重複檢查到沒有任何位址出示這張憑證的版本；仍出示 → `unconfirmed`（`remove_still_served`），連不到 → `unconfirmed`（`remove_not_confirmed`）。不回滾。
  6. `cleanup()`（保留出廠預設）；失敗只加警告 `cleanup_failed`，結果仍是成功。
  7. 沒有位址時結果 `written_unconfirmed`。
- 主控台：
  - migration `0018`：`push_job.job_type` 的 CHECK 加 `remove`（降級時若已有移除工作則拒絕，不改寫紀錄）。
  - `POST /api/bindings/{id}/remove`：202 回工作；範圍外 404；權限不足 403（成功與失敗都寫 `push.request`，`job_type=remove`、`remove_from_device`）；目標鎖定或已有工作 409；服務沒有出廠預設 422 `remove_unsupported`。工作的 `version_id` 記設備上的版本（綁定的目前版本，沒有則憑證的目前版本或最新版本）。移除不檢查憑證是否仍開放給這個 Site（W2-b 只限制推送什麼）。
  - worker：`success`／`written_unconfirmed` → 刪除綁定並寫 `binding.delete`（系統、`remove_from_device`、`job_id`）；`success` 且是管理服務 → 從釘選中移除這張憑證所有版本的指紋（**核心程式：釘選**），不加任何新指紋。其他結果綁定保留，量到的指紋照常記在綁定。移除不自動重試。worker 中斷時的遺失工作與推送相同視為 `unconfirmed`。
  - `GET /api/device-kinds` 加 `removable_services`。
- 畫面：目標頁刪除綁定的確認對話框，對可移除的服務（且同時有兩種權限）多一個勾選框「也從設備移除這張憑證」，預設不勾；勾選時文字改為移除，並說明流程與管理介面要重新釘選。送出後前往該工作的明細頁。推送紀錄的類型篩選加「從設備移除」，步驟、原因與警告有中文。

### 與計畫的差異【判讀】

- R-d 原文是「工作期間接受舊指紋與任何新指紋」。實作**沒有**加入「接受任何指紋」：PVE 綁回 `pve-ssl.pem` 後的 `cleanup()` 不連線，移除流程在指紋改變後不再呼叫管理 API，不需要放寬釘選。之後的設備若需要在指紋改變後再連線，`cleanup()` 會因指紋不符失敗，只記警告 `cleanup_failed`，到時再提出。
- 計畫寫「失敗時可以重試或只刪綁定」：畫面沒有另外的重試按鈕，再刪一次綁定、勾或不勾即可。
- 「設備上的不是這張憑證」時拒絕（`remove_not_ours`）是計畫沒寫的保護：只移除平台推上去的憑證，避免把別人換上的憑證拿掉。

### 測試

- `tests/test_push_remove.py`（9 項）：成功時綁回出廠預設、清理、刪綁定、取消釘選、三筆稽核；設備上不是這張憑證時拒絕且不動設備；已是出廠預設；仍出示時 `unconfirmed` 並保留綁定與釘選；設備錯誤 `failed_unchanged` 且不重試；沒有位址的服務 `written_unconfirmed` 與警告；422／409；權限與範圍（operator 403、唯讀 403、稽核 403、其他 Site 404、其他租戶 404，各寫失敗稽核；Site 管理員可以）；`removable_services`。
- `tests/test_push_proxmox.py`：PVE 端到端最後加移除：回到 `pve-ssl.pem`、綁定刪除、釘選清空。
- `tests/test_cli_and_migrations.py`：`0018` 升降級往返。
- `tests/test_proxmox_lab.py`（`@pytest.mark.lab`，**未執行**）：加第 7 步「推送 E → 移除 → 回到節點自己的憑證」，原本的清理改為第 8 步（R-g）。
- 前端 `canRemoveFromDevice`（需要兩種權限與登記的服務）。

### 已知限制

- PVE 移除後管理介面是節點自己的憑證，要重新讀取並釘選指紋，才能再推送。
- 只有目標頁可以刪除綁定（憑證明細的綁定表格只能檢視與推送）。
- 未經實機驗證；PVE249 的移除步驟只在專案負責人要求時執行（R-g）。PR 附手動檢查清單。


### WP-7 合併、本機測試與實機操作

- PR #54 由專案負責人 2026-12-09 16:42 合併（main `543fa87`）。
- crx-dev 實測（`crx-dev-m4-wp7-check.sh`）2026-12-09 17:10：10 項全部通過（migration 0017 → 0018、pytest 34 項、vitest 335 項、前端新版、`GET /api/device-kinds` 的 proxmox 可移除服務為 `management`、不存在的綁定移除回 404、`job_type=remove` 篩選）。
- 專案負責人 2026-12-09 17:15～17:20 在 crx-dev 畫面上對 PVE249 實際操作（稽核紀錄與推送工作明細截圖）：立即 SSL Check 成功 → 刪除綁定並勾選「也從設備移除」→ 移除工作 17:17:44 建立、17:17:55 結束，推送前指紋 `3C:83:…:00:13`（平台推上去的憑證），推送後指紋 `31:4A:…:06:A9`（節點自己的 `pve-ssl.pem`，與 WP-5b 實測時讀到的相同），所有步驟完成，系統寫入 `binding.delete` → 重新讀取指紋並釘選 → 新增綁定、立即推送（17:19:19 完成，稽核結果成功）→ 再刪除綁定。這是畫面上的實機操作，不是 `test_proxmox_lab.py`（lab 測試仍未執行）。
- 手動檢查回報（同日）：第 2 項「勾選後對話框文字改成移除」不符預期：說明文字有換，但標題與按鈕仍是「刪除」。下方後續修正處理。

## M4 WP-7 後續修正：刪除對話框、工作明細、稽核 Log 的推送目標與憑證欄（2026-12-09）

專案負責人 2026-12-09 17:37 看過 WP-7 的實機操作後提出三項；稽核欄位的做法 17:39 決定（「表格與 CSV 都加」，建議採用）。

### 內容

- 刪除綁定的確認對話框：勾選「也從設備移除這張憑證」時，標題改為「從設備移除並刪除綁定」，確認按鈕改為「移除」；取消勾選恢復「刪除綁定」／「刪除」。`useConfirmDialog` 改為回傳開啟中的對話框（Naive UI `DialogReactive`），讓呼叫端在對話框開著時改標題與按鈕文字；其他呼叫端不受影響。【判讀】專案負責人說「對話框文字沒有改成移除」，截圖中說明文字已是移除，所以理解為標題與按鈕。
- 推送工作明細頁的「步驟」區塊標題改為「工作明細」（只改顯示文字；推送紀錄、稽核的步驟名稱不變）。
- 稽核 Log 新增兩欄「推送目標」（`target_name`）與「憑證」（`certificate_name`），表格與 CSV 共用（`app/audit/related.py`）：
  - 與客戶、Site 名稱相同，是讀取時衍生的欄位，不在雜湊範圍內，既有紀錄不改寫，離線驗證不受影響。
  - 推送目標：`details.target`（推送、綁定、清理、重試的紀錄），或目標本身的紀錄的 `details.name`。
  - 憑證：`details.certificate`（紀錄當時寫下的名稱）優先；否則依 `details.certificate_id`（或憑證本身紀錄的物件 ID）查目前名稱。**只在紀錄所屬的客戶內查**，不會顯示其他客戶的憑證名稱；平台紀錄（沒有客戶）不查。
  - 之後的 `binding.update`（修改後的憑證）、`binding.check`、延後清理排程與自動重試的稽核 `details` 加 `certificate_id`，讓這兩欄有值。舊的 `binding.check` 紀錄沒有憑證 ID，憑證欄空白。
  - CSV 預設欄位從 18 欄變 20 欄，兩個新欄位放在「動作」之後；`columns` 參數可指定。★ 與設計 v5「CSV 預設全部 18 欄」不同，需同步回設計文件（02 §8.4，Q-33 相關）。
  - 已存過欄位設定的帳號，新欄位會出現在最後面（顯示並匯出）；可拖到想要的位置，或按「重設」回到預設順序。

### 測試

- `tests/test_audit_related.py`（4 項）：查詢與 CSV 都帶兩欄（推送、綁定、目標、憑證紀錄，名稱優先於 ID，其他客戶的憑證 ID 不解析，格式錯誤或不存在的 ID、平台紀錄為空）；CSV 20 欄與欄位子集；客戶管理員只看到自己客戶的紀錄，看不到其他客戶的憑證名稱。
- 既有稽核查詢、匯出測試照舊通過（`CSV_COLUMNS` 改為 20 欄）。
- 前端：lint、typecheck、vitest 335 項、build。

### 已知限制

- 憑證欄顯示憑證**目前**的名稱（紀錄沒有寫下名稱時）；憑證改名後，舊紀錄也會顯示新名稱。
- 對話框標題與按鈕的切換沒有自動化測試（`pages.spec.ts` 只檢查頁面能載入），列入手動檢查。

### WP-7 後續修正合併與本機測試

- PR #55 由專案負責人 2026-12-09 18:23 合併（main `c371148`）。
- crx-dev 實測（`crx-dev-m4-wp7-followup-check.sh`）2026-12-09 23:32：10 項全部通過（pytest 41 項、vitest 335 項、前端新版、查詢每筆都有兩個新欄位、CSV 20 欄且新欄位在「動作」之後、最近 20 筆推送紀錄中 8 筆兩欄都有值，例如 `PVE249`／`wp4-crx-dev-test-02dd56`）。
- 手動檢查 5 項：專案負責人 2026-12-09 23:55 回報全部正確。

## M4 WP-6：FortiGate management Connector（2026-12-09）

計畫 `WP-6-Plan.md`（2026-12-09 17:30）。專案負責人 2026-12-09 23:55 回覆「接著下一步」，視為核准 AUTH-WP-6（W6-a～W6-h 依建議）【判讀：當時待決的是 AUTH-WP-6 卡片，回覆前一則訊息說明「等你核准就開始」】。

### 決定（AUTH-WP-6）

| 編號 | 決定 |
| --- | --- |
| W6-a | 上傳格式：PKCS#12，在記憶體組成，隨機一次性密碼（PBES2／AES-256／SHA-256） |
| W6-b | 中繼匯入 CA 庫（`scope=global`），已有相同指紋就跳過；cleanup 不刪 CA |
| W6-c | M4 不加 VDOM 參數；管理介面憑證是全域設定，一律 `scope=global`；Token 的管理員要能管理全域設定 |
| W6-d | 匯入後在物件 `comments` 寫標記；cleanup 只刪有標記、不在保留清單、沒被使用的 |
| W6-e | 設定 `admin-server-cert` 時連線中斷：重新讀取設定確認，確認不了走既有回滾路徑 |
| W6-f | 從設備移除時換回出廠的 `Fortinet_GUI_Server`（FortiOS 7.2 起）；設備上沒有時被拒絕 |
| W6-g | 「先比對指紋再送 Token」的連線元件從 `proxmox.py` 抽成共用的 `app/connectors/pinned_http.py`，行為不變；認證只用 `Authorization: Bearer`，不用 `access_token` 查詢參數 |
| W6-h | 模擬設備依文件撰寫並標「未經實機驗證」；實機測試時錄下去敏回應，再補 `tests/fixtures/fortigate/` |

### 內容

- `app/connectors/fortigate.py`：設備定義 `fortigate`（預設埠 443、服務 `management`、`management_service="management"`、`rollback_by_reupload=False`、`factory_objects={"management": "Fortinet_GUI_Server"}`、推送後確認第一次等 5 秒）；帳密 `api_token`（`SecretStr`，16～64 個英數字）；沒有參數。
- 七個方法（**Connector 介面不變**）：
  - `read_binding`：`admin-server-cert` 與該物件憑證的指紋。
  - `upload`：CA 匯入、PKCS#12 匯入、寫標記；名稱已存在就拒絕。
  - `bind`／`rollback`：設定 `admin-server-cert`。
  - `commit`：不做事。
  - `cleanup`：見 W6-d。
- 物件名稱：FortiOS 的 local 憑證名稱上限 35 字，`<簡稱>-<yyyymmdd>` 超過時截短簡稱、保留日期（【判讀】規則寫「名稱用 `CertMaterial.object_name()`」，不超過 35 字時兩者相同）。
- `app/connectors/pinned_http.py`（W6-g，**核心程式：設備連線的信任檢查**）：程式碼從 `proxmox.py` 原樣搬移，另加 `url_host()`；Proxmox 測試全部照過。
- `default_devices()`／`default_connectors()` 登記 FortiGate；不需要 migration（W2-a）。
- 畫面：設備種類「FortiGate」、帳密欄位「REST API Token」與說明（表單由 `/api/device-kinds` 產生）。
- `lab/inventory.example.yaml` 加 FortiGate 範例（只有格式）；`docs/connectors/fortigate.md`。

### 與計畫的差異【判讀】

- 從設備移除後的 `cleanup`：管理介面換回 `Fortinet_GUI_Server` 後，指紋不在這次工作的釘選裡，`cleanup` 連不上，只記警告 `cleanup_failed`，匯入的物件留在設備上（已解除綁定、有標記）。這就是 WP-7【判讀】預告的情況（R-d 原文「工作期間接受任何新指紋」當時沒有實作）。這次**沒有**改 agent 放寬釘選，因為那等於把 Token 送給推送後確認看到的任何憑證；留下的物件由之後同一台設備的延後清理刪除，或手動刪。是否要依 R-d 放寬，另外提出。
- 綁定時連線中斷、而重新讀取因指紋不符失敗：視為「設定已改變」，交給 agent 的推送後確認判斷（只會發生在換成沒有釘選的憑證，也就是從設備移除）。

### 測試

- `tests/test_fortigate_connector.py`（19 項，模擬 FortiGate `tests/fortigate_fake.py`）：
  - 登記與定義。
  - 帳密格式（不合法字元、多餘欄位，錯誤不含 Token），`credential_public` 為空。
  - 名稱截短。
  - `read_binding`（Token 只在標頭）。
  - 上傳：CA 匯入一次、自簽根不送、`pkcs12`／`global`、標記；已有 CA 不重複，同名拒絕。
  - 綁定時斷線（確認成功；換成未釘選憑證）；斷線且讀不到設定時報錯。
  - 回滾綁回舊物件；舊物件不明或不存在時拒絕。
  - cleanup 只刪自己的、沒被使用的。
  - 指紋不符或沒有釘選時不送任何請求。
  - 錯誤代碼不含 Token。
  - 經 agent 的四種情境：成功、已回滾、回滾失敗、推送前連不到；另加「綁定沒生效」。
  - 從設備移除：回到出廠憑證、警告 `cleanup_failed`；設備上不是這張憑證時拒絕。
- `tests/test_push_fortigate.py`：中控台端到端。建目標、帳密（不回顯）、綁定（SSL Check 留空）、讀取並釘選、推送成功並改釘新指紋，再從設備移除；Token 不進稽核。
- `tests/test_fortigate_lab.py`（`@pytest.mark.lab`，**未執行**）：7 步（記下開始的憑證、成功、已回滾、回滾失敗、連不到、從設備移除、清理）。
- Proxmox 的 Connector、端到端測試照過（共用元件搬移後行為不變）。

### 已知限制

- **未經實機驗證**；API 細節見 `docs/connectors/fortigate.md`「已知限制」。FG100F 的實機測試只在專案負責人要求時執行。
- 不支援 HA 叢集、VDOM 內的服務、SSL VPN 與 captive portal（M5）。
- PKCS#12 的加密方式若 FortiOS 7.2 不接受，實機測試時改用 3DES。

## M4 WP-6 合併、範圍調整與 FortiGate 第一次實機測試（2026-12-10）

### 合併與本機測試

- PR #56 由專案負責人 2026-12-10 00:46 合併（main `a7a981f`）。
- crx-dev 實測（`crx-dev-m4-wp6-check.sh`）2026-12-10 01:09：13 項全部通過（pytest 38 項、FortiGate lab 測試可收集 7 項、vitest 335 項、前端新版、`/api/device-kinds` 有 `fortigate`、不合法參數 422 並寫入稽核、沒有留下測試目標）。worker 連得到 FG100F `172.16.0.254:9443`。
- 手動檢查第 1 項：畫面一度顯示 `targets.kinds.fortigate`，原因是瀏覽器分頁還是重建前的前端；重新整理後正常（專案負責人 01:27 截圖）。

### 範圍與順序（專案負責人決定）

- **Ubuntu／AlmaLinux（WP-3）移出 M4**（2026-12-10 01:28，卡片選「移出 M4，放到最後補」）：實驗室沒有 Linux 主機。M4 的完成判準改為只看 Proxmox VE 與 FortiGate management；Linux 推送等整個系統完成後再補。★ 與設計 v5 的 P2「Ubuntu、AlmaLinux、Proxmox VE、FortiGate management」不同，需同步回設計文件。
- **先跑實機測試收尾 M4，再開始 M5**（01:29）。M4 之後的優先順序：FortiWeb（M5）、Aruba MM／MD（M6）；Aruba 是否提前，在 `/start-milestone M5` 時排定（專案負責人 01:11）。
- **FortiGate 要支援 VDOM**（專案負責人 01:24）：SSL VPN 與認證用的憑證可以在各 VDOM 獨立設定。M4 的管理介面是全域設定，不受影響（W6-c）；M5 的 FortiGate SSL VPN 與認證憑證要能指定 VDOM，可能放在綁定上（一台 FortiGate 多個 VDOM），在 M5 計畫提出。FG100F 目前沒有開多 VDOM（01:30）；驗證 VDOM 需要一台開多 VDOM 的實驗室 FortiGate。

### 第一次實機測試（FG-VM）

專案負責人改用實驗室的 FortiGate VM（FG-VM，FortiOS 7.2.14，沒有開多 VDOM，管理埠 443）執行 `pytest -m lab tests/test_fortigate_lab.py`（2026-12-10 10:07）：4 項通過、3 項失敗。

- 通過：
  - 第 1 步：開始時管理介面用的是內建的 `self-sign`（不是 `Fortinet_GUI_Server`）。
  - 第 2 步（成功）：CA 匯入（`scope=global` 在沒有 VDOM 時可用）、PKCS#12 匯入（**PBES2／AES-256 被接受**）、設定 `admin-server-cert`、推送後確認，全部成功。
  - 第 5 步（推送前連不到）。
  - 第 7 步：綁回 `self-sign`，並刪除有標記的測試憑證（`DELETE` 可用）。
- 失敗（第 3、4、6 步，結果都是 `failed_unchanged`，設備沒有改變）：第二次匯入同一張中繼 CA 時，`POST monitor/vpn-certificate/ca/import` 回 HTTP 500。
- 原因（唯讀診斷 `fg-lab-diag.py`，10:22）：
  - FortiOS 7.2.14 的 `GET cmdb/vpn.certificate/ca` 與 `.../local` 回傳的 `ca`／`certificate` 欄位是空字串，Connector 比對不到已有的 CA，所以重複匯入。
  - `GET monitor/system/certificate/download?mkey=<名稱>&type=ca` 回傳 PEM（`application/octet-stream`），算出的指紋與匯入的中繼相符；`self-sign` 用 `type=local` 下載回 404。
  - CA 清單的 `source` 有 `bundle`（內建公開根，約 150 張）、`user`；`Fortinet_GUI_Server` 在 local 憑證中（`source=factory`）。

### 修正（分支 `feat/m4-wp6-fortigate-lab-fix`）

- CA 比對：列出 CA 庫，跳過 `source=bundle`，其他的用下載取得 PEM 再比對指紋；全部找到就停止。
- `read_binding` 與上傳後的指紋確認改用下載（`type=local`）；下載不到（`self-sign`）時指紋留空，由 agent 的 TLS 確認判斷（與原本行為相同）。
- 模擬 FortiGate 依實機改寫：清單的 `ca`／`certificate` 為空、CA 清單有 bundle 根、提供下載、`no_download` 模擬 `self-sign`；新增「同一張中繼第二次推送」的測試。
- Connector 介面不變；修正後要再跑一次 FG-VM 的 lab 測試。

## M4 實機測試結果（2026-12-10）

### FortiGate（FG-VM）

- PR #57（實機修正）由專案負責人 2026-12-10 10:43 合併（main `d3382d7`）。
- 重跑 `pytest -m lab tests/test_fortigate_lab.py`（11:01）：**7／7 通過**。成功、已回滾、回滾失敗、推送前連不到、從設備移除（換回 `Fortinet_GUI_Server`）都在實機確認；最後綁回 `self-sign`，刪除 4 張測試憑證。
- 從設備移除後的清理如預期連不上（警告 `cleanup_failed`，指紋已改變），留下的測試憑證由第 7 步刪除。是否依 R-d 放寬，於 M4 驗收時提出。
- FG-VM 的 CA 庫有一張序號不是正數的 CA，cryptography 發出棄用警告；未來版本改成 `ValueError` 時，這張 CA 只會被略過比對，不影響推送，所以不改程式。

### Proxmox VE（PVE249）

- 第一次（11:10）：1／8。inventory 的 `node` 寫 `PVE249`，實際節點名稱是小寫 `pve249`（`hostname`，單機、沒有叢集）。Proxmox 節點名稱分大小寫，pveproxy 把請求當成轉送到別的節點，回 HTTP 596。在讀取綁定就停止，節點沒有改變。M4-Q10 記錄的「PVE249」是設備名稱，不是節點名稱。
- 專案負責人在對話中貼出 Token secret，已請他作廢並重建（不寫入任何檔案）。
- 第二次（11:29，`node: pve249`）：**7／8 通過**。成功、已回滾（重傳 A，M4-Q15）、回滾失敗、推送前連不到、從設備移除（回到 `pve-ssl.pem`，清理成功）都在實機確認。
- 失敗的第 6 步是測試本身的時序問題：前一步刪除自訂憑證並重新載入後，測試馬上讀取節點出示的憑證，pveproxy 還沒換好，推送前檢查記下的是舊的測試憑證。回滾（`DELETE` + reload）本身成功，但回滾確認以記下的舊憑證為準，所以判為回滾失敗。【判讀】這是測試的問題，不是 Connector 的問題；實際使用時，只有在重新載入後幾秒內開始下一個工作才會發生，記入 `docs/connectors/proxmox.md` 的已知限制。
- 修正（分支 `feat/m4-lab-results`）：
  - `tests/test_proxmox_lab.py` 回到節點憑證後，等 pveproxy 換好（最多 60 秒）再繼續。
  - `lab/inventory.example.yaml` 與 `docs/connectors/proxmox.md` 的節點名稱改為 `pve249`，並說明大小寫要相同。
- 待辦：重跑第 6 步。
- PR #58（PVE lab 測試等待與測試結果文件）由專案負責人 2026-12-10 11:40 合併（main `e65653a`）。
- 第三次（11:44）：**5／8**，第 1～5 步通過。crx-dev 跑的還是合併前的測試檔（錯誤行號與 `d3382d7` 相同），PR #58 的測試等待沒有用上。
  - 第 6 步：測試刪除自訂憑證並重新載入（節點 journal 11:44:44），3 秒後推送工作的 `bind` 又重新載入（11:44:47）。第二次 HUP 送到時 pveproxy 主程序正在重啟，服務停掉（`inactive (dead)`），管理介面連不上。之後回滾 `device_timeout`、回滾確認 `unreachable`，第 7、8 步跟著失敗。專案負責人在節點上恢復服務。
  - 【判讀】這不只是測試的問題：正式推送時，推送後確認在第一次檢查（5 秒）就失敗並回滾，回滾的重新載入就可能落在上一次重啟的空窗，讓客戶的 PVE 管理介面停掉。
- 決定（專案負責人 2026-12-10 12:08，選建議方案）：Proxmox Connector 每次重新載入都等 PVE 的背景工作結束（`GET /nodes/{node}/tasks/{upid}/status`，最多 60 秒），再多等 5 秒。分支 `feat/m4-pve-reload-wait`。
  - 等待期間連線中斷或逾時繼續查；憑證指紋不符代表節點已改出示別張憑證（已重啟），結束等待；工作失敗 `device_api_error`，逾時 `device_timeout`。
  - 不改 Connector 介面，屬 `bind`／`rollback` 內部行為。回滾邏輯相關，PR 標示人工審閱。
- 待辦：crx-dev 更新到最新 main 後重跑 PVE249 lab 測試。
- PR #59（重新載入等背景工作結束）由專案負責人 2026-12-10 13:07 合併（main `58fca18`）。
- 第四次（13:13）：5／8，與第三次相同。crx-dev 的 `git pull` 因本機修改了 `lab/inventory.example.yaml` 而中止，仍是 `d3382d7`。pveproxy 再次停掉，專案負責人恢復服務。之後以 `git stash` 收起本機修改再更新。
- 第五次（13:35，`58fca18`）：**7／8**。pveproxy 不再停掉；從設備移除與清理通過。第 6 步回滾本身成功（約 8 秒），但推送前檢查記下的是前一張測試憑證，回滾後節點出示 `pve-ssl.pem`，判為回滾失敗。
  - 原因：pveproxy 重新載入後，新 worker 約 2 秒後啟動，舊 worker 還會出示舊憑證約 5 秒（journal 的 `worker exit` 在新 worker 啟動 5 秒後）。原本只多等 5 秒，測試又只看到一次節點憑證就繼續，下一個工作的推送前檢查剛好連到舊 worker。
  - 【判讀】正式使用時，同一目標在重新載入後幾秒內開始下一個工作（例如移除後立即推送）也會遇到，所以調整 Connector，不只改測試。
  - 修正（分支 `feat/m4-pve-reload-settle`）：等待由 5 秒改為 10 秒（在 12:08 決定的做法內調整數值）；lab 測試回到節點憑證後，改為連續三次 TLS 檢查都看到節點自己的憑證（以 `read_binding` 讀到的 `pve-ssl.pem` 指紋為準）才繼續。
- PR #60（等待改為 10 秒）由專案負責人 2026-12-10 14:52 合併（main `ce5d642`）。
- 第六次（15:09，`ce5d642`）：**8／8 通過**（330 秒），pveproxy 一直是 `active`。PVE249 的實機測試完成。

## M4 收尾：R-d 移除後清理與實機錄下的回應（2026-12-10）

`/verify-milestone M4`（2026-12-10 15:40，main `ce5d642`，報告在專案檔案 `m4-verify/M4-Verify-Report-2026-12-10.md`）列出兩項待處理：從 FortiGate 移除憑證後私鑰留在設備上（R-d），以及開工計畫寫的實機錄下的回應（`tests/fixtures/<設備>/`）還沒做。專案負責人 16:04 決定兩項都在 M4 完成；16:08 核准收尾計畫（RD-a～RD-e、FX-a～FX-d，依建議）。

### R-d：移除後清理（PR A，分支 `feat/m4-rd-remove-cleanup`）

- RD-a：FortiGate 的 `read_binding()` 經已釘選的連線下載 `Fortinet_GUI_Server`，把指紋放在 `DeviceBinding.details["default_fingerprint"]`。agent 的移除流程在 `cleanup()` 時只多信任這一張（`runner._with_default_pin`）。不信任推送後確認看到的其他憑證：Token 只會送給設備在原釘選連線中自己報告的憑證。
- RD-b：`app/connectors/base.py` 新增鍵名常數 `DEFAULT_FINGERPRINT_DETAIL`，與既有的 `ROLLBACK_DETAIL` 同類。**沒有增減 Connector 介面方法**。
- RD-c：移除成功後仍不自動釘選出廠憑證，目標為「缺指紋」，由人重新讀取比對後釘選（R-d 原決定不變）。
- RD-d：PVE 不改（`cleanup()` 不連線）。
- RD-e：讀不到出廠憑證時（例如下載失敗），維持原本行為：警告 `cleanup_failed`，物件留在設備上。
- 代價：FortiGate 的 `read_binding()` 多一次下載（推送與移除時各一次）。
- 測試：`test_agent_runner.py::test_cleanup_after_removal_trusts_only_the_reported_default`、`test_fortigate_connector.py::test_read_binding`、`::test_remove_binds_the_factory_certificate`（清理刪掉物件、沒有警告）、`::test_remove_without_the_factory_fingerprint_leaves_the_object`；lab 第 6 步改為斷言沒有 `cleanup_failed` 且刪掉 E。

### 實機錄下的回應

- FX-a：lab 測試加上錄製開關 `CRX_LAB_RECORD=<目錄>`（`tests/lab_recorder.py`）：包住 `PinnedTransport`，把每個回應的方法、路徑、查詢、狀態碼、內容類型與內容存成 JSON。不寫請求內容（含私鑰與一次性密碼）與標頭（Token）。不改正式程式。
- FX-b：去敏腳本 `backend/scripts/desensitize_fixtures.py`：
  - 實驗室名稱與位址換成代號；
  - 鍵名像機密的值改成 `<removed>`；
  - 序號與 Token ID 換成固定代號；
  - 每張憑證換成 `<<CERT:cert-N>>`，另存 `certs.json` 描述 CA、自簽與簽發關係；
  - 最後自我檢查，有殘留就以非 0 結束，只列檔名與種類。
  - 我會在上傳後逐檔檢查，才列入 commit。
- FX-c：重播測試用程式內的 TLS 假設備，不用 respx。【判讀】兩個 Connector 都走指紋釘選的自訂 transport，respx 攔不到。
- FX-d：重播範圍：讀取綁定、上傳、綁定、回滾、清理、移除、FortiOS 7.2.14 的空字串與下載 API、PVE 的工作狀態。
- 順序：PR A 合併後，專案負責人在 crx-dev 跑一次 FortiGate 與 PVE 的 lab 測試，開錄製，同時驗證 R-d。去敏後上傳，再做 PR B（`feat/m4-connector-fixtures`）。

### PR A 合併與錄製的實機測試（2026-12-11）

- PR A 已合併（PR #61，2026-12-11 00:37，main `394daa3`）。
- 專案負責人在 crx-dev 以 main `394daa3` 開錄製跑兩台的 lab 測試：**15 項中 14 項通過**。
  - PVE249：8／8。
  - FG-VM：第 1～6 步通過。**第 6 步（R-d）在實機確認**：移除工作綁回 `Fortinet_GUI_Server` 後，清理信任設備先前報告的出廠憑證，刪掉 A、B、C、E 四張測試憑證，沒有 `cleanup_failed`。
  - FG-VM 第 7 步失敗（`device_trust_failed`），原因在測試本身：測試把管理憑證綁回 `self-sign` 後馬上讀取設備出示的憑證當作 pin，FortiOS 卻在 API 回應後過一下子才換掉 HTTPS 憑證，測試讀到的還是 `Fortinet_GUI_Server`，下一個 API 呼叫碰到的已是 `self-sign`。綁回本身成功；測試憑證已在第 6 步刪除，設備上只留測試 CA（W6-b）。
  - 修正（PR B）：lab 測試第 7 步改為等設備出示的憑證與綁回前不同、且連續三次握手相同，再把前後兩個指紋都當 pin（`test_fortigate_lab.py::_after_switch`）。待下一次 FortiGate lab 測試確認。
- 去敏：專案負責人執行腳本（結束碼 0），上傳輸出。逐檔檢查時發現腳本漏掉的資料（都不是密碼或金鑰）：
  - PVE 工作狀態的 `user`：專案負責人的 PVE 帳號名稱（只換掉了其中的節點名稱）；
  - 節點憑證主旨與 SAN 中的內部網域；
  - PVE 叢集 CA 的 UUID（`OU=`）；
  - FortiGate `cmdb/system/global` 是整台設備的全域設定。
- 腳本補強（同在 PR B）：
  - `user`／`username` 的值換成 `crx@pve`；
  - 憑證主旨、簽發者、SAN 中的 DNS 名稱換成 `<第一段>.lab.example`；
  - UUID 換成固定代號；
  - 與憑證同列的指紋換成 `<<FP:cert-N>>`，重播時換成替代憑證的指紋；
  - `cmdb/system/global` 只留 Connector 讀的欄位（`admin-server-cert`、`admin-sport`）；
  - 自我檢查加上指紋、UUID、內部網域與帳號名稱；
  - 可以對已去敏的輸出再跑一次，`certs.json` 沿用。
  - 補強後的腳本是對上傳的輸出重跑的，原始錄製沒有離開 crx-dev。重跑後再逐檔檢查，沒有殘留。專案負責人可刪除 crx-dev 上的 `/tmp/crx-fixtures`。
- 重播（FX-c、FX-d）：
  - `tests/fixtures/fortigate/`：76 個回應；`tests/fixtures/proxmox/`：64 個回應；各有一個 `certs.json`。
  - `tests/replay_device.py`：程式內的 HTTPS 設備，依錄下的順序回應。請求的方法、路徑、查詢與錄下的不同，就回 HTTP 599，測試失敗；錄下的請求沒用完，也算失敗。
  - `stand_ins()` 依 `certs.json` 為每個代號產生替代憑證與金鑰。
  - 【判讀】lab 每次都產生新的測試 CA，主旨都一樣，腳本又是以主旨找簽發者，所以 `certs.json` 可能指向較早一次的 CA。測試憑證的簽發者因此由重播測試明確指定，例如 FortiGate 的 A、B、E 由 `cert-10`（`CA_Cert_3`）簽發。
  - `tests/test_fortigate_replay.py`（5 項）：
    - 讀取 `self-sign` 的綁定：下載回 404，出廠憑證可以下載；
    - 推送時設備上沒有中繼 CA，所以匯入；
    - 中繼 CA 已在設備上（下載 `CA_Cert_3` 比對到），不再匯入，然後回滾；
    - 從設備移除後清理刪掉四張；
    - 未錄下的請求會讓重播失敗。
  - `tests/test_proxmox_replay.py`（5 項）：
    - 讀取節點憑證；
    - 推送並等重新載入的背景工作（三次 `running` 後 `stopped`）；
    - 重傳回滾；
    - 刪除自訂憑證回滾；
    - 從設備移除。
  - 重播是在 Connector 層：依 agent 的呼叫順序直接呼叫 Connector。agent 的 TLS 確認不在重播範圍，由 `fortigate_fake.py`、`proxmox_fake.py` 的流程測試涵蓋。

### PR B 合併與實測（2026-12-11）

- PR B 已合併（PR #62，2026-12-11 01:25，main `d14d674`）。
- crx-dev 實測（01:35，main `d14d674`）：
  - 重播與去敏測試 14 項通過；
  - FG-VM lab 測試 **7／7**（206 秒），第 7 步的修正在實機確認；
  - crx-dev 上的原始錄製已刪除。
- `/verify-milestone` 列的第 1、2 項（R-d、錄下的回應）都已完成。

## M4 驗證與驗收（2026-12-11）

時間為台北時間。

### 驗證（`/verify-milestone`）

第一次驗證：2026-12-10 15:40，在雲端開發容器執行。範圍是 M4 開始前的 main `21669f2`（PR #45）到 `ce5d642`（PR #60），共 15 個 PR（#46～#60）。報告在專案檔案 `m4-verify/M4-Verify-Report-2026-12-10.md`。

| 項目 | 結果 |
| --- | --- |
| 後端 | ruff、ruff format、mypy 通過；`pytest -m "not lab"` 1376 項通過；`lab` 測試依規則不執行 |
| 前端 | lint、typecheck、build 通過；測試 335 項通過 |
| Compose | `config -q` 通過 |
| 安全檢查 | 機密不在 diff；推送目標、綁定、推送紀錄的查詢經 tenant／site 過濾並有跨租戶測試；成功與失敗都寫稽核；設備帳密只能寫入，不出現在 log、例外、稽核、步驟與 Valkey；api 不連設備，推送只在 worker 內建的 crx-agent 執行；沒有 jt-ipam 程式碼；未修改 `docs/design.md`、`CHANGELOG.md`、`docs/ui/`；按鈕符合 `pages.spec.ts` |
| 對外連線只連實驗室設備 | 通過：程式不寫死設備位址；設備連線只連登錄位址，且要在 `CRX_AGENT_DEVICE_NETWORKS` 內（空值＝全部拒絕）；lab 測試只接受 `10.16.0.0/24`、`172.16.0.0/24` |
| Planned 標記 | 過期，已在本次收尾修正（見下方「收尾修正」） |

收尾重跑（2026-12-11，main `d14d674`）：驗證後又合併了 PR #61、#62，所以收尾時重跑一次。
- 後端：ruff、ruff format、mypy 通過；`pytest -m "not lab"` 1394 項通過。
- 前端：lint、typecheck、build 通過；測試 335 項通過。
- Compose：`config -q` 通過。
- 安全檢查（`ce5d642..d14d674`）：
  - 沒有 migration、API、畫面的變更；
  - 正式程式只改了 `app/agent/runner.py`、`app/connectors/base.py`、`app/connectors/fortigate.py`（R-d）；
  - 新增的連線只在 lab 測試（實驗室網段）與重播測試（127.0.0.1）；
  - fixtures 經 gitleaks 掃描與逐檔檢查。

### 完成判準（M4 開工計畫 §4）

| 判準 | 結果 |
| --- | --- |
| 每個 Connector 在實驗室通過四種情境（M4-Q05） | 通過（範圍調整後）。<br>PVE249：8／8（2026-12-10 15:09 與 2026-12-11 兩次）。<br>FG-VM：7／7（2026-12-10 11:01 與 2026-12-11 01:35）。<br>兩台都含成功、已回滾、回滾失敗、推送前連不到，以及從設備移除。<br>★ Ubuntu／AlmaLinux 由專案負責人 2026-12-10 01:28 決定移出 M4（見「M4 WP-6 合併、範圍調整與 FortiGate 第一次實機測試」），等整個系統完成後再補；與設計 v5 P2 不同，需同步回設計文件 |
| 結果判定表每一列都有自動測試 | 通過：`test_agent_decision.py`、`test_agent_runner.py` |
| 模擬測試涵蓋四種情況 | 通過：`fortigate_fake.py`、`proxmox_fake.py`；另有實機錄下的回應與重播測試（`tests/fixtures/`，PR #62） |
| 同一目標同時只跑一個工作；回滾失敗鎖定，直到有權限的人解除 | 通過：`test_push_jobs.py` |
| 設備帳密只能寫入，不外洩 | 通過：`test_targets_api.py`、`test_push_units.py`、`test_agent_protocol.py` |
| `app/agent` 不 import API、資料庫；訊息可 JSON 往返 | 通過：`test_agent_boundary.py`、`test_agent_protocol.py` |
| 設備連線只連登錄位址、在允許網段內 | 通過：`test_agent_policy.py`、`test_push_units.py` |
| 跨租戶讀不到目標、綁定、推送紀錄 | 通過 |
| 每個動作（成功與失敗）都寫稽核 | 通過 |
| 每個 WP 合併後在 crx-dev 實測 | 通過：各 WP 的結果記在各節；實機修正 PR #57～#62 以實機測試確認 |

### 驗收

**專案負責人 2026-12-11 01:43 確認 M4 驗收通過**（卡片選「確認驗收，手動項目列後續」）。尚未回報的畫面檢查與下列實機項目列為後續待辦，不影響驗收。

### 待處理（不影響 M4 驗收，另案處理）

- 畫面檢查尚未回報：
  - WP-4a（推送目標與綁定）13 項：只回報過選單與稽核項目；
  - WP-4b（立即推送、推送紀錄、工作明細、影響範圍圖）13 項；
  - 在畫面上對 FG-VM 推送與從設備移除（只在 lab 測試驗證過）。
- PVE 最小權限 Token（`crx@pve`，`Sys.Audit`、`Sys.Modify` 在 `/nodes/pve249`）沒有實機驗證：實機測試用的是專案負責人自己的 Token。
- FG100F 實體機（FortiOS 7.2.13）沒有跑實機測試；FortiGate VDOM 支援排入 M5（專案負責人 2026-12-10 的需求）。
- PVE249 現在出示 `pve-ssl.pem`：平台上若有這個目標，要重新讀取指紋並釘選。
- 先前在對話中貼出的 PVE Token 要作廢並重建。
- FG-VM 的 CA 庫有一張序號不是正數的 CA，cryptography 讀取時會發出棄用警告；未來版本改成例外時，要確認這張 CA 被略過，不影響推送。
- ★ Ubuntu／AlmaLinux（原 WP-3）、F5／Check Point／Windows IIS（專案負責人 2026-12-10 15:08 決定以 Ansible Collections 作為參考、寫原生 Connector）：都等整個系統完成後再做。
- 下一個 Milestone：M5，先做 FortiWeb，再做 Aruba MM／MD（M6）。順序在 `/start-milestone M5` 時確認。

### 收尾修正

- `.claude/rules/connectors.md`：
  - 各設備 Connector 的現況（Proxmox VE、FortiGate；Linux 移出 M4）；
  - Q-03 改為已決定（M4-Q05 四種情境，加上從設備移除）；
  - `tests/fixtures/<設備>/` 與重播、錄製、去敏的做法；
  - `docs/connectors/<設備>.md` 已有兩份。
- `docs/README.md`：connectors 一列改為兩份都已實機驗證。

## UI v2：Design System v2 改版（2026-12-12）

範圍：專案負責人 2026-12-11 提出用 Google Stitch 換介面風格（選單結構與頁面階層不變）。依 D1，這是跨功能的介面改版，不是 Milestone。排程：閒置自動登出完成後、M5 之前（專案負責人 2026-12-11 17:31 決定）。Stitch 只用來探索畫面；正式規範是由 Stitch 成果整理出的 Design System v2，`docs/ui/` 是它的匯出副本，不把 Stitch 的 HTML／Tailwind 放進程式。時間為台北時間。

### 決定

| 編號 | 議題 | 決定 | 時間 |
| --- | --- | --- | --- |
| — | 深度 | 外框與元件整個重做（Logo 保留，色系以美觀為主）；表格維持拖拉換欄位順序、拖拉調整寬度、顯示／隱藏欄位；「新增」「欄位」等頁面按鈕放在左側；保留路徑導覽，樣式配合新風格 | 12-11 17:24 |
| — | 畫板 | 推送影響範圍圖（憑證 → 綁定 → 設備）改為畫板，先做唯讀 | 12-11 17:31 |
| V2-Q1 | 畫板位置 | 新增「憑證拓撲圖」選單與頁面（從憑證看／從裝置看），對應設計 v5 的憑證關聯圖（Q-08） | 12-12 02:23 |
| V2-Q2 | Stitch 自己加的東西 | 全部做：全域搜尋、通知鈴、版本標籤、側欄派送節點狀態與快速匯入／返回、憑證清單 KPI、頭像 | 12-12 02:23 |
| V2-Q3 | 深色狀態色 | 改用 DS v2 的顏色（橘 `#fdba74`、紅 `#fca5a5`），綠色維持 GitHub 綠（`#238636` 底白字）。取代 M3 WP-6b 與 PR #42 在 `app.css`／`theme/naive.ts` 的深色覆寫 | 12-12 02:23 |
| V2-Q4 | 內文字級 | 14px | 12-12 02:23 |
| V2-Q5 | DS 正本 | `docs/ui/` 由 Claude 依核准的 DS v2 產生，專案負責人更新 DS 正本；之後正本重新匯出有差異時，以正本為準另開同步 PR | 12-12 02:23 |
| V2-Q6 | 通知鈴 | A：先用現有資料（推送失敗、回滾、即將到期）做下拉清單，「已讀」存在個人偏好；M7 事件做好後再接上 | 12-12 13:17 |
| V2-Q7 | 側欄派送節點狀態 | A：先顯示內建 agent（1／1）；M5 模式 B 做好後再顯示外部節點 | 12-12 13:17 |
| — | Git 流程 | UI v2 的 WP-1～WP-5 比照 WP 流程（M2-Q16）：每個 WP 先授權；Claude 列出 commit 分組，同意後 commit；push 與開 PR 另外同意；合併由專案負責人。不適用於其他非 WP 修改 | 12-12 17:19 |

### Q-20、Q-23 與 D6

DS v2 定義了路徑導覽（膠囊加 chevron 分隔，取代 Powerline 箭頭色塊）與側欄選取標示（深色側欄上的選取膠囊，取代「[ ]」）。專案負責人核准 DS v2，所以 Q-23、Q-20 改依 DS v2 處理，D6「不修改這兩處樣式」不再適用：路徑導覽在 WP-1 改，側欄在 WP-2 改。

### WP 拆分

| WP | 內容 | 分支 |
| --- | --- | --- |
| WP-1 | `docs/ui/` 換成 v2、重新產生 token、Naive UI 主題、移除深色覆寫、路徑導覽改膠囊 | `feat/ui-v2-wp1-tokens` |
| WP-2 | 外框（側欄、頂列、版本標籤、頭像、側欄底部節點狀態與捷徑）、Card、KPI、狀態徽章圖示、登入頁 | `feat/ui-v2-wp2-shell` |
| WP-3 | 頁面按鈕移到左側、間距換成 token、憑證清單 KPI（沿用既有 `/api/certificates/summary`，不需要新 API） | `feat/ui-v2-wp3-toolbars` |
| WP-4 | 憑證拓撲圖選單與頁面（Vue Flow 為新依賴，需另外核准），唯讀 | `feat/ui-v2-wp4-topology` |
| WP-5 | 全域搜尋 API（依客戶與 Site 過濾）與通知鈴 | `feat/ui-v2-wp5-search-bell` |

### WP-1：Token、主題、路徑導覽（AUTH-UI-WP1，2026-12-12 17:20）

| 議題 | 內容 |
| --- | --- |
| DS | `docs/ui/` 換成 v2：tokens.json（version 2）、components.css、README.md、元件說明新增 AppShell、Breadcrumb、Card、GlobalSearch、NotificationBell、Toolbar、TopologyCanvas，移除 GlassPanel。`npm run tokens` 重新產生三個檔案 |
| 主題 | `theme/naive.ts` 不再覆寫深色狀態色（刪除 `DARK_GREEN`、`DARK_ORANGE`、`DARK_RED`）；`errorColor` 改用 `danger`（危險按鈕、表單錯誤），狀態徽章仍用各自的 `status-*`；Card 16px 圓角、`shadow-card`、不畫框（深色的 `shadow-card` 含 1px hairline） |
| 深色覆寫 | 刪除 `styles/app.css` 的 `[data-theme='dark']` 狀態色區塊；`ChainGraph.vue` 原本就只用 token，只更新註解 |
| 路徑導覽 | 由 WP-2 提前：v1 箭頭色塊的外框要同時對上層底色（`bg-300`）與目前層填色（淺色 `accent`）達 3:1，v2 淺色主題沒有任何顏色做得到（對 `bg-300` 要亮度 ≤ 0.23、對 `accent` 要 ≥ 0.31）。改用 DS v2 的膠囊（`.crx-crumbs*`）與 chevron 分隔；行為（連回離開時的清單、群組層不可點、窄螢幕只顯示最後兩層、長名稱截斷）不變 |
| 過渡 | 退場 token（`glass-fill`、`glass-border`、`crumb-border`、`glow-brand`）與 `.crx-glass` 別名保留到 WP-2 換外框後移除。WP-1 合併後是「新配色＋舊外框」 |
| 延後到 WP-2 | Breadcrumb.md 的「頂層頁面也顯示一層」「第一層帶選單圖示」「明細名稱用 code 樣式」：會改變每個頁面的版面，與外框一起做 |
| 測試 | `scripts/tokens.spec.ts` 改為 v2 的期望值，加狀態色、`danger`、側欄文字的對比檢查；`theme/naive.spec.ts` 改為檢查 token 本身；`AppBreadcrumb.spec.ts` 依新規格重寫。`pages.spec.ts` 不動（按鈕過渡規則 D5 不變） |

WP-1 已合併（PR #65，2026-12-12 20:50，main `6a9124d`）；crx-dev 實測 12 項通過、手動畫面檢查 9 項通過（2026-12-13 00:52）。

### WP-2：外框與共用元件（AUTH-UI-WP2，2026-12-13 00:57）

專案負責人回「WP-2 照計畫」，W2-Q1、W2-Q2 依建議。分支 `feat/ui-v2-wp2-shell`，從 main `6a9124d` 開。只改前端與 `docs/ui/`，後端不動。

| 編號 | 議題 | 決定 |
| --- | --- | --- |
| W2-Q1 | 頂欄標語 | 維持「憑證派送與檢測平台」（不用 Stitch 的「企業憑證生命週期控制台」）；`AppShell.md` 改回 |
| W2-Q2 | 側欄底部派送節點 | 灰點加「派送節點：內建 · 1」，不寫「已連線」：目前沒有 agent 連線狀態可查（`/health` 只表示 api 活著，arq 沒有 worker 心跳）。滑過說明「目前不檢查連線狀態」。真正的狀態等 M5 模式 B；若要提早，另案做 worker 心跳 API |

| 議題 | 內容 |
| --- | --- |
| 外框 | `App.vue`：頁面四周與區塊間 20px（`page-gutter`，640px 以下 12px）；側欄 `sidebar-bg` 深色（兩個主題都是）、20px 圓角、248px／收合 64px、sticky 滿高，只有選單捲動；頂欄白卡 60px、sticky，上方間距用第二層陰影塗成頁面底色，捲動時內容不會從縫隙露出。拿掉玻璃、品牌光暈、`--crx-header-height` |
| 側欄選單 | 「功能導覽」標題；主項目 40px、圖示 20px，子項目 34px；選取為膠囊（`nav-selected-*`），取代「[ ]」與樹狀線（Q-20）。`theme/naive.ts` 的 Menu 改用 `sidebar-*`、`nav-selected-*`；收合後的彈出選單沿用一般底色 |
| 側欄底部 | 新元件 `SiderFooter.vue`：派送節點（W2-Q2）、捷徑（一般頁面「快速匯入憑證」，需 `cert.write`；憑證明細頁「返回憑證清冊」，連回離開時的清單）、版本（`/health` 的版本號） |
| 頂欄 | Logo 32px；使用者選單加首字頭像（顯示名稱的第一個字）。640px 以下只顯示頭像（完整名稱仍在按鈕的無障礙名稱）、隱藏標語；480px 以下只顯示 Logo 圖形（連結的無障礙名稱為 CertRoboX），頂欄不會橫向捲動 |
| 路徑導覽 | WP-1 延後的部分：頂層頁面也顯示一層；第一層帶選單圖示（16px）。明細名稱不用 code 字型（`Breadcrumb.md` 已改） |
| 共用元件 | `StatusBadge` 加 14px 圖示（`STATUS_ICONS`）；`KpiTile` 改為白卡、圓形圖示、28px 數字，首頁 KPI 加圖示；`BrandMark` 頂欄 32px、登入頁 56px 圖形放在 `bg-200` 圓角方塊 |
| 登入頁 | 置中白卡（420px、20px 圓角）、卡片內 Logo 與標題、品牌色柔光背景、帳號與密碼欄左側圖示。登入流程（兩步驟、SSO、TOTP、錯誤訊息）不變 |
| DS 匯出副本 | `tokens.json`、`components.css` 刪除退場 token（`glass-fill`、`glass-border`、`crumb-border`、`glow-brand`）與 `.crx-glass`，重新產生；`AppShell.md`（W2-Q1、W2-Q2）、`StatusBadge.md`（圖示改 `calendar-off`、`help`：此版 `@vicons/tabler` 沒有 `calendar-x`、`help-circle`）、`Breadcrumb.md`、`README.md` 同步（V2-Q5） |
| 與計畫不同 | 側欄捷徑不用 `ActionButton`：深色側欄上外框按鈕的對比不足，改為有樣式的連結，不新增按鈕例外（D5）；收合時捷徑與版本隱藏，只留節點圓點（計畫是圖示加提示）。登入頁沒有「或」分隔線與獨立的 SSO 按鈕：SSO 本來就在輸入帳號後的流程裡，改版面會動到流程。`ChainGraph`、`ImpactTree`、`CertChainDialog` 已沒有殘留的玻璃樣式，未修改 |
| 已知 | 內容區比 v1 窄約 40px（側欄 248px 加間距）。憑證清單預設欄寬合計 1610px，原本就會橫向捲動，「操作」欄固定在右側；1440px 寬時「狀態」欄在捲動前被遮住較多，屬既有行為 |
| 測試 | `layout.spec.ts`（側欄膠囊、收合、子項目高度、深色圓角側欄、頁面間距、浮動頂欄、不再有玻璃與光暈）、`theme/naive.spec.ts`（Menu 用側欄 token 與對比）、`StatusBadge.spec.ts`（圖示、KpiTile）、`pages.spec.ts` 只改路徑導覽與 app shell 兩段（頂層一層、第一層圖示、側欄底部、依權限的捷徑、收合、頭像）。按鈕規則一段（D5 過渡期）不動 |

WP-2 已合併（PR #66，2026-12-13 01:26，main `ad02280`）；crx-dev 實測 13 項通過（2026-12-13 02:01）、手動畫面檢查通過（2026-12-13 02:04）。唯讀帳號一項因尚無唯讀帳號略過，由 `pages.spec.ts` 的權限測試涵蓋；首頁 KPI 不是連結，所以沒有「滑過外框」（是檢查清單寫錯）；手機寬度一項為選做。

### WP-3：頁面工具列、間距、憑證清單 KPI（AUTH-UI-WP3，2026-12-13 08:55）

專案負責人回「WP-3 照計畫」，W3-Q1～W3-Q5 都依建議（A）。分支 `feat/ui-v2-wp3-toolbars`，從 main `ad02280` 開。只改前端與文件，後端不動。

| 編號 | 議題 | 決定 |
| --- | --- | --- |
| W3-Q1 | 憑證清單 KPI | 4 張卡：總數、即將到期、緊急、已過期。數字用既有的 `GET /api/certificates/summary`（依客戶與 Site 過濾，跟著目前除了狀態以外的篩選）。說明寫門檻來源（「到期提醒天數內」「緊急天數內」），不寫死天數：門檻依每張憑證與每個客戶設定（Q-27 E2） |
| W3-Q2 | 原本的 5 個狀態篩選標籤 | 換成 KPI 卡：點「即將到期／緊急／已過期」篩選該狀態，再點一次取消；點「總數」清除狀態篩選。「有效」「待簽回」放篩選列的「全部狀態」下拉（含全部 5 種） |
| W3-Q3 | 表格內按鈕顏色 | 照 DS v2 `Button.md`：一般操作 `ink`、危險 `danger`，取代 M1d／D5 的「一般 accent、危險 status-critical」。`CLAUDE.md`、`.claude/rules/frontend.md` 同步 |
| W3-Q4 | 憑證清單「狀態」欄被固定的「操作」欄遮住 | 預設欄位順序把「狀態」放在「名稱」後面；SHA-256 指紋預設隱藏（可在「欄位」打開）。已儲存個人欄位設定的帳號保留原設定，可用「欄位」的還原預設 |
| W3-Q5 | 區塊卡片右上角的按鈕 | 也移到卡片內容最上方、靠左，與頁面工具列一致 |

| 議題 | 內容 |
| --- | --- |
| 頁面標題 | 新元件 `PageHeader.vue`：`<h1 class="crx-page-title">`（DS `display` 字級）加下方 `.crx-toolbar`（靠左）。清單頁與設定頁的標題從卡片標題列移出，卡片不再有標題。刪除 `app.css` 舊的 `.crx-page-title`（把字級改回 `title`）。首頁也改用 `PageHeader`，KPI 列改用共用的 `.crx-kpi-row` |
| 工具列靠左 | 原本 `#header-extra`（卡片右上角）的按鈕都移到標題下方或卡片內容最上方，順序：主要動作 → 其他動作 → 危險動作最後。`.crx-table-tools`（「欄位」按鈕）改為 `flex-start`，區塊卡片的「新增」「匯入新版本」等放在「欄位」前面。對話框底部按鈕不動 |
| 憑證清單 | KPI 卡是原生 `<button>`（`aria-pressed` 表示目前篩選的狀態；`KpiTile` 新增 `pressed` 與 `click`），不是 Naive UI 按鈕，D5 過渡期的按鈕測試不受影響。筆數改放「欄位」旁 |
| 表頭 | 不再轉大寫、不加字距（DS v2 的標籤不轉大寫） |
| 間距 | 57 處固定 px 間距中 51 處換成 `space-*` token。保留 6 處不在尺度上的微調：`PasswordRequirements` gap 6px、`CertChainDialog` padding-left 20px 與 margin-top 2px、`ChainGraph` padding 1px、`SettingsView` margin-bottom 20px 與 gap 6px |
| 篩選列 | 行內篩選表單（憑證、使用者、身分來源、檢測）不保留標籤與錯誤訊息的空間（`show-label`、`show-feedback` 關閉；欄位本來就用 placeholder），換行時列距 `space-3` |
| 與計畫不同 | `ActionButton` 加 `tone`（`accent`／`ink`），表格按鈕用 `ink`；`danger` 按鈕改用 `danger` token（全站，不只表格）：WP-1 已把 Naive UI 的 `errorColor` 改成 `danger`，統一後危險按鈕與表單錯誤同色。`AccountView` 是區塊卡片組成的設定頁，沒有頁面層級的動作，未改版面。`TargetPinsCard` 抓取指紋對話框內嵌的卡片保留 `#header-extra`（在對話框裡，不是頁面） |
| 登入頁靠上 | 專案負責人 2026-12-13 10:12 要求（WP-3 計畫外，併入 WP-3）：登入卡片改為水平置中、垂直靠上，上方距離 `10vh`（介於 32～120px），品牌柔光跟著卡片位置。DS 匯出副本 `docs/ui/README.md` 的「置中白卡」同步改寫（V2-Q5），DS 原始檔由專案負責人更新 |
| 測試 | `pages.spec.ts` 新增「頁面工具列（UI v2 WP-3）」一段：只剩對話框用 `#header-extra`、清單頁標題與左側工具列、憑證清單 KPI 順序與數字、點選篩選與取消、狀態下拉、預設欄位順序、表格按鈕 ink／danger；`layout.spec.ts` 檢查 `.crx-table-tools` 靠左、表頭不轉大寫、沒有舊的 `.crx-page-title`。按鈕規則一段（D5 過渡期）不動 |

WP-3 已合併（PR #67，2026-12-13 10:30，main `50d5c5c`）；crx-dev 實測 12 項通過（2026-12-13 11:07）。手動檢查時專案負責人提出下面的修正；唯讀帳號一項因尚無唯讀帳號略過。

### WP-3 後續修正：按鈕跟在標題後面（專案負責人 2026-12-13 11:07）

分支 `feat/ui-v2-wp3-followup`，從 main `50d5c5c` 開。只改前端與文件。

| 議題 | 內容 |
| --- | --- |
| 頁面按鈕 | 專案負責人：「改放在標題後面，抓一個定位點讓每頁按鈕都在相同位置」。`PageHeader` 改為標題與按鈕同一列，標題放在固定寬度的欄位裡；窄螢幕時按鈕換到下一行 |
| 卡片按鈕 | 專案負責人：明細頁的動作按鈕「也放在該卡片標題的後面」、每張卡片位置相同。新元件 `CardHeader.vue`，放在 `n-card` 的 `#header`：標題 → 按鈕同一列。【判讀】區塊卡片（版本、CSR、綁定、指紋釘選、Site）的新增按鈕也一起移到卡片標題後面，「欄位」仍在表格左上方；推送工作明細的結果徽章、使用者明細的稽核連結也放在同一列 |
| 定位點 | 【判讀】頁面與卡片共用一個起點：`app.css` 的 `--crx-action-start`（228px，從內容區左緣算），所以頁面按鈕與卡片按鈕上下對齊。228px 容得下最長的中文頁面標題（6 字、24px）與卡片標題（8 字、18px）；物件名稱（例如憑證名稱）比較長時按鈕往後推 |
| 頁面表單 | 截圖標出「開始檢測」在右下角：頁面上的表單送出按鈕改靠左、主要按鈕在前（新檢測、建立自簽／CSR／匯入、身分來源設定的儲存）；檢測頁提示列裡的按鈕跟在文字後面。對話框底部的「取消／確定」維持靠右（DS） |
| 搜尋／清除與「欄位」同一列 | 專案負責人 2026-12-13 11:25：憑證清單的「搜尋／清除」、稽核 Log 的「套用／清除」和「欄位」放在一起，放在「欄位」的位置。【判讀】使用者清單、檢測紀錄的「搜尋／清除」也一起改。順序：搜尋（套用）→ 清除 →「欄位」→ 筆數或其他標籤。搜尋按鈕移出表單後仍是表單的送出按鈕（`form` 屬性指向篩選表單），在欄位按 Enter 一樣會搜尋 |
| 憑證清單沒有刪除按鈕 | 目前沒有刪除憑證的功能（後端沒有 API），所以清單只有「詳細」。表格內的紅色按鈕在密碼規則、角色指派、客戶的 Site、推送目標的綁定等表格。要加刪除憑證需另外設計（綁定、私鑰銷毀、稽核） |
| DS 匯出副本 | `Toolbar.md`、`Button.md` 改為「標題同一列、標題後面、固定起點」與「頁面表單按鈕靠左」（V2-Q5），DS 原始檔由專案負責人更新 |
| 測試 | `pages.spec.ts`：客戶明細與憑證明細的按鈕在卡片標題列（`card-toolbar`），右上角沒有按鈕；頁面表單沒有 `justify="end"`；憑證、使用者、檢測紀錄、稽核 Log 的表格工具列依序是搜尋（套用）、清除、欄位，搜尋按鈕仍送出篩選表單。`layout.spec.ts`：`PageHeader`、`CardHeader` 同一列、共用 `--crx-action-start` |

WP-3 後續修正已合併（PR #68，2026-12-13 15:17，main `1a50a4a`）；crx-dev 實測 11 項通過（2026-12-13 15:34）。手動檢查時，「名稱很長」「對話框」「窄螢幕」三項的看法另外說明（窄螢幕只有排不下時才換行），唯讀帳號一項略過。

### WP-4：憑證拓撲圖（AUTH-UI-WP4，2026-12-13 20:37）

專案負責人在決定卡上選「照計畫（W4-Q1～Q5 都選 A）」。分支 `feat/ui-v2-wp4-topology`，從 main `1a50a4a` 開。計畫見專案檔案 `ui-restyle/WP-4-Plan.md`。

| 編號 | 議題 | 決定 |
| --- | --- | --- |
| W4-Q1 | 畫板用什麼做 | A：Vue Flow，只在拓撲圖頁載入。安裝時 npm 顯示 `@vue-flow/core` 已停止維護（deprecated），官方改名為 `@xyflow/vue`（同一個專案的 v2，MIT）。改用 `@xyflow/vue` 2.1，小地圖已內建，只多一個直接依賴；連帶裝進 `@xyflow/system`、`@vueuse/core` 14 與 d3 的 drag／zoom／selection／interpolate（ISC）。套件名稱的改變由專案負責人在決定卡上確認（2026-12-13 21:31，「改用 @xyflow/vue 2.1」） |
| W4-Q2 | 資料從哪來 | A：新增兩支唯讀 API：`GET /api/topology/certificates/{id}`、`GET /api/topology/targets/{id}`。權限 `cert.read`；憑證經 `read_filter`、推送目標經 `site_filter`，範圍外回 404。每個綁定附「最近一次推送工作」，用 `(binding_id, created_at)` 索引一次查出。讀取不寫稽核（M1a） |
| W4-Q3 | 憑證明細裡的影響圖 | A：拿掉樹狀影響圖（`ImpactTree.vue`），改成「綁定」卡片標題後面的「在拓撲圖查看」按鈕 |
| W4-Q4 | 狀態對照 | A：憑證節點用到期狀態；服務節點用最近一次推送結果（沿用 M4-Q06 的等級），沒推送過是灰色「未推送」；裝置節點取它底下服務最差的等級，被推送工作鎖住時顯示「推送中」。SSL Check 結果只放在服務節點的說明 |
| W4-Q5 | 入口 | A：推送紀錄明細「查看憑證拓撲圖」、憑證明細「綁定」卡片與推送目標明細「綁定」卡片的「在拓撲圖查看」 |

實作時的【判讀】：

| 議題 | 內容 |
| --- | --- |
| 最近一次推送 | 只算「推送」類型的工作。清理舊憑證只整理設備上的舊物件，從設備移除的工作屬於已刪除的綁定，兩者都不代表憑證是否已在設備上（計畫第 5 節原寫「包含清除、移除類型」，改為排除） |
| 「無法確認」的顏色 | 沿用 M4-Q06：「無法確認」「已寫入，未能確認」是橘色（`urgent`），不是計畫寫的紅色；徽章文字仍寫明結果 |
| 回滾的字 | DS 圖例寫「已回復」，推送結果的既有文字是「已回滾」；同一個畫面統一用「已回滾」。DS 也跟著改（專案負責人 2026-12-13 21:26）：已寫進 `docs/ui/components/TopologyCanvas.md`（DS v2 正本，見下方 V2-Q5 修訂） |
| 看不到的憑證 | 從裝置看時，呼叫者讀不到的憑證只顯示名稱（現有綁定清單本來就會顯示名稱），不給狀態，也不能點 |
| 服務節點的連結 | 有推送紀錄時連到最近一次推送工作；沒有時不加連結。憑證、裝置節點連到各自的明細頁 |
| 版面 | 欄內由上往下排，較矮的欄對齊最高欄的中間；裝置依它第一個服務出現的順序排，減少連線交錯。「符合畫面」最大 100%，底部留空間給左下的縮放控制與右下的小地圖 |
| 無障礙與列印 | 畫板下方「關聯清單」表格列出同樣的綁定（表格設定鍵 `topology_bindings`）；列印時不印畫板 |
| 圖示 | 選單「憑證拓撲圖」用 Tabler `Affiliate`；節點：憑證 `Certificate`、服務 `Plug`、裝置 `Server` |
| 深色節點卡片 | 專案負責人 2026-12-13 21:13 反映深色的卡片不明顯：畫板放在 `bg-100` 的卡片裡，節點也是 `bg-100`，只有 DS 的 hairline 外圈。深色時節點改用 `bg-200` 底色加 1px `input-border` 外框，圖示底改 `bg-300`；只用既有 token，淺色不變。DS 也跟著改（專案負責人 2026-12-13 21:26）：已寫進 `docs/ui/components/TopologyCanvas.md`（DS v2 正本，見下方 V2-Q5 修訂） |
| 狀態邊條 | 專案負責人 2026-12-13 21:18 要求：每張節點卡片左邊加一條 4px 的狀態色邊條（與徽章同一個等級的 `--status-*`），淺色與深色都有；「未推送」（unknown）用中性的 `input-border`，不用狀態色 |
| 小地圖 | 專案負責人 2026-12-13 21:22 要求：卡片超過 10 張才顯示小地圖（`MINIMAP_MIN_CARDS`），卡片少時一個畫面就看得完，不需要。DS 也跟著改（專案負責人 2026-12-13 21:26）：已寫進 `docs/ui/components/TopologyCanvas.md`（DS v2 正本，見下方 V2-Q5 修訂） |

| 項目 | 內容 |
| --- | --- |
| 測試 | 後端 `tests/test_topology_api.py`（4 項）：兩種視角的內容、最近一次推送（略過清理工作、執行中的工作）、Site 與租戶範圍（404）、沒有 `cert.read`（403）、讀取不寫稽核、看不到的憑證只有名稱。前端 `composables/topology.spec.ts`（8 項）：狀態對照、三欄排版、連線、網址參數；`pages.spec.ts`（7 項）：選單位置、兩種視角從網址開啟、API 錯誤、三個入口按鈕；另有小地圖門檻 1 項 |

### V2-Q5 修訂：`docs/ui/` 是 DS v2 正本（2026-12-13 21:38）

原本的 V2-Q5 是「`docs/ui/` 由 Claude 依核准的 DS v2 產生，專案負責人更新 DS 正本」，沿用 v1.3 時代「正本在外部（Claude 上的設計系統）」的說法。但 DS v2 是專案負責人用 Google Stitch 設計後，由 Claude 依成果寫成 `docs/ui/`，外部並沒有 v2 的正本。專案負責人在決定卡上選「docs/ui 就是正本」：

| 項目 | 內容 |
| --- | --- |
| 正本 | `docs/ui/` 就是 DS v2 正本，不再另外維護外部原始檔 |
| 修改方式 | 先經專案負責人核准（WP 計畫或對話中明確同意），在 PR 中改 `docs/ui/`，記入本文件；改完執行 `npm run tokens` 並 commit 產物 |
| 連帶修改 | `CLAUDE.md`、`.claude/rules/frontend.md`、`.claude/skills/verify-milestone/SKILL.md`、`docs/README.md`、`docs/ui/README.md`、`README.md` 的「匯出副本，不直接修改」改為上述規則；`docs/design.md` 仍是原始設計的匯出副本，不變 |
| 之前的紀錄 | WP-1～WP-4 文中「DS 匯出副本」「DS 原始檔由專案負責人更新」的待辦一併結案，不需要另外同步 |

WP-4 已合併（PR #69，2026-12-13 21:46，main `5019e6a`）；crx-dev 實測 14 項通過（2026-12-13 22:07；腳本寫的「預期 12 項」是算錯，基本項目是 11 項加 npm 3 項）。

### WP-4 後續修正：拓撲圖先顯示全部（2026-12-13 22:09）

專案負責人在 crx-dev 檢查時反映：沒有選憑證或裝置時畫面是空的，希望先顯示全部，再用選擇器篩選。在決定卡上選「全部，最多 200 個綁定」。分支 `feat/ui-v2-wp4-overview`，從 main `5019e6a` 開。

| 項目 | 內容 |
| --- | --- |
| API | 新增唯讀 `GET /api/topology/overview`：呼叫者看得到的全部綁定（範圍與綁定清單相同：`cert.read`，推送目標經 Site 過濾），依憑證名稱、推送目標名稱、服務排序，最多 `OVERVIEW_LIMIT` = 200 個；另回 `total`（全部數量）與 `limit`。附最近一次推送工作、畫得到的推送目標與 Site，以及呼叫者讀得到的憑證（讀不到的只顯示名稱）。讀取不寫稽核（M1a） |
| 畫面 | 沒有選擇時畫出全部，「從憑證看」是 憑證 → 服務 → 裝置，「從裝置看」是 裝置（依名稱）→ 服務 → 憑證；同一台裝置只畫一次。選擇器可清除，清除後回到全部。卡片標題「關聯拓撲：全部」。超過 200 個時，畫板上方用警告提示列說明總數；沒有任何綁定時顯示空狀態 |
| 排版 | 三種視圖共用同一個排版函式（`relationGraph`），單張憑證與單台裝置的畫法不變 |

【判讀】：

| 議題 | 內容 |
| --- | --- |
| 上限怎麼切 | 依憑證名稱排序後取前 200 個綁定，同一張憑證的綁定盡量完整；`total` 讓畫面能說出被省略多少 |
| 切換視角 | 全部的資料只抓一次，切換「從憑證看／從裝置看」時重畫，不再呼叫 API；從單一對象回到全部時重新抓 |
| 提示文字 | 選擇器的提示改成「全部憑證（輸入名稱篩選）」「全部推送目標（選一台篩選）」，讓使用者知道沒選時看的是全部 |

| 項目 | 內容 |
| --- | --- |
| 測試 | 後端 `tests/test_topology_api.py` 加 3 項：全部的內容與排序、Site 與租戶範圍（Site 管理員只看到自己 Site 的、其他客戶看到空的、稽核員 403）、上限（`total` 仍算全部）與讀不到的憑證。前端 `composables/topology.spec.ts` 加 2 項（兩種視角的全部）、`pages.spec.ts` 加 2 項（預設顯示全部並切換視角、超過上限的提示與沒有綁定） |

WP-4 後續修正已合併（PR #70，2026-12-14 00:23，main `ed4ca42`）；crx-dev 實測 15 項通過，手動檢查 7 項通過（2026-12-14 00:55）。

### WP-5：全域搜尋與通知鈴（AUTH-UI-WP5，2026-12-14 00:58）

專案負責人在決定卡上選「照計畫（W5-Q1～Q6 都選 A）」。分支 `feat/ui-v2-wp5-search-bell`，從 main `ed4ca42` 開。計畫見專案檔案 `ui-restyle/WP-5-Plan.md`。依據 V2-Q2（做全域搜尋與通知鈴）與 V2-Q6 A（通知鈴先用既有資料）。

| 編號 | 議題 | 決定 |
| --- | --- | --- |
| W5-Q1 | 搜尋 API 的形式 | A：一支彙總的唯讀 API `GET /api/search?q=`（2～200 字，否則 422），一次回三組，每組最多 5 筆並附總數。每組沿用它自己清單的範圍與搜尋條件：憑證經 `read_filter` 與憑證清單的搜尋（名稱、Subject、SAN、指紋、序號），推送目標經 Site 過濾（`site_filter`）與推送目標清單的搜尋（名稱、主機、IP），客戶與 Site 經 `tenant_filter`／`site_filter`。只回顯示用欄位，不回設備參數與帳密。讀取不寫稽核（M1a） |
| W5-Q2 | 客戶與 Site 那組給誰看 | A：照 DS，只有平台帳號（帳號不屬於任何客戶）；客戶帳號的回應是 `null` |
| W5-Q3 | 「查看全部」連過去的清單沒有搜尋框 | A：`GET /api/targets`、`GET /api/tenants` 加 `q` 參數；推送目標清單、客戶清單加搜尋框（網址 `?q=`）。客戶清單的 `q` 比對客戶名稱，或它底下呼叫者讀得到的 Site 名稱 |
| W5-Q4 | 通知鈴要不要列「無法確認」 | A：要。推送組列最近 7 天結果為失敗（設備未變更、未回滾）、未執行、已回滾、回滾失敗、無法確認的工作；DS 已補上 |
| W5-Q5 | 未讀怎麼算 | A：時間晚於最後查看時間就算未讀。推送用工作結束時間；憑證用進入緊急或過期的時間（過期是到期日；緊急是到期日減「客戶的緊急天數 + 1」天，與清單以整天計算剩餘天數的定義一致），不需要新資料表 |
| W5-Q6 | 頂欄圖示按鈕的例外清單 | A：`pages.spec.ts` 的 `BUTTON_EXCEPTIONS` 加入 `NotificationBell.vue`（只加這一項），`.claude/rules/frontend.md` 同步改為四個 |

實作時的【判讀】：

| 議題 | 內容 |
| --- | --- |
| 已讀怎麼寫入 | 計畫寫「走既有的 `PATCH /api/me/preferences`」。改為專用的 `POST /api/notifications/seen`，由伺服器寫入現在時間：用瀏覽器的時間會因電腦時鐘不準而算錯未讀。欄位仍存在個人偏好（`notifications_seen_at`），`PATCH /api/me/preferences` 不接受這個欄位（422）。個人偏好屬已核准的 M1e 例外，不寫稽核，沒有新增例外 |
| 偏好存成 JSON | 個人偏好改用 `model_dump(mode="json")` 存入 JSONB，時間存成 ISO 字串；既有欄位都是字串、布林與字典，存法不變 |
| 權限 | 通知 API 需要 `cert.read`（沒有時 403），兩組再各自依範圍過濾。搜尋 API 不回 403：沒有 `cert.read` 時憑證與推送目標兩組是空的。畫面上沒有 `cert.read` 的帳號不顯示鈴；搜尋框在有 `cert.read`，或平台帳號有 `tenant.read` 時顯示 |
| 推送組的工作類型 | 不分推送、清理、移除，只看結果；清理或移除失敗同樣需要人處理 |
| 到期組的排序 | 最近進入緊急或過期的在前，很久以前就過期、可能已經不用的憑證排在後面 |
| 「查看全部」回到同一頁 | 頁面依路徑重用，只換網址參數不會重新讀取篩選條件。新增 `composables/viewReload.ts`：從搜尋開啟目前所在的清單時，讓頁面重新建立 |
| 窄螢幕 | DS 沒寫：≤ 640px 時搜尋框平常縮成只有圖示的小膠囊，聚焦時展開蓋住整個頂欄；沒有新增按鈕（所以不必再加例外）。已寫進 `docs/ui/components/GlobalSearch.md` |
| 鈴的版面 | 狀態徽章固定 96px 一欄，讓標題對齊；副標時間用「yyyy/mm/dd hh:mm」。已寫進 `docs/ui/components/NotificationBell.md`（96px 已由下方「WP-5 後續修正」取代） |
| 背景更新 | 每 2 分鐘以背景請求（`X-CRX-Background`）更新，不延長閒置時間；打開鈴時的那次讀取算使用者操作 |

| 項目 | 內容 |
| --- | --- |
| 測試 | 後端 `tests/test_search_api.py`（6 項）：客戶範圍內的分組與排序、主機與 IP、Site 管理員與其他客戶的範圍、平台帳號的客戶與 Site 組、平台稽核員與客戶稽核員得到空結果、每組上限與 422、推送目標與客戶清單的 `q`（含 Site 名稱只比對讀得到的 Site）、讀取不寫稽核。`tests/test_notifications_api.py`（4 項）：兩組內容與排序、7 天邊界、未讀與 `POST /seen`、偏好保留與不可由 PATCH 修改、Site 與客戶範圍、每個帳號各自的已讀、上限、沒有 `cert.read` 時 403、不寫稽核。前端 `composables/globalSearch.spec.ts`（8 項）、`composables/notificationBell.spec.ts`（4 項）、`pages.spec.ts` 加 6 項（鈴的紅點與已讀、搜尋分組與鍵盤、`/` 快捷鍵、稽核員看不到、兩個清單的 `?q=`），頂欄圖示按鈕數改為 4 |

WP-5 已合併（PR #71，2026-12-14 01:43，main `ce33728`）。

### WP-5 後續修正：通知鈴狀態欄與拓撲圖滾輪（2026-12-14 12:00）

專案負責人在 crx-dev 使用時反映三點（附截圖）：通知鈴的狀態文字太長時與標題重疊；憑證拓撲圖用滑鼠滾輪就會放大縮小，希望取消；要縮放時 Windows 用按住 Ctrl 加滾輪，macOS 用觸控板的縮放手勢。分支 `feat/ui-v2-wp5-followup`，從 main `ce33728` 開。

| 項目 | 內容 |
| --- | --- |
| 通知鈴狀態欄 | 原本徽章欄固定 96px，「失敗，設備未變更」等較長的標籤會超出並蓋到標題。改為每組一個兩欄格線（`grid` + `subgrid`）：徽章欄寬度取該組最寬的徽章，標題欄填滿剩下的寬度並以省略號截斷。面板寬度維持 360px（試過 400px，窄螢幕時面板左側超出畫面） |
| 拓撲圖滾輪 | 一般滾輪不再縮放，也不被畫板攔下，在畫板上捲動就是捲動頁面。縮放改為 Ctrl + 滾輪（Windows、Linux，Mac 接滑鼠也適用）或觸控板捏合（macOS 的捏合手勢在瀏覽器裡是帶 `ctrlKey` 的滾輪事件），以及左下的 −／+ 按鈕。這兩種縮放都由 Vue Flow 處理，並擋下瀏覽器對整頁的縮放。設定集中在 `composables/topology.ts` 的 `WHEEL_ZOOM`（`zoomOnScroll: false`、`zoomOnPinch: true`、`preventScrolling: false`、`zoomActivationKeyCode: null`） |

【判讀】：

| 議題 | 內容 |
| --- | --- |
| 「Ctrl + +/-」的意思 | 解讀為按住 Ctrl 再用滾輪往上／往下縮放。鍵盤的 Ctrl + 加號／減號是瀏覽器整頁縮放，不攔截 |
| macOS 的 Cmd + 滾輪 | Vue Flow 預設在 macOS 按住 Cmd 時滾輪也會縮放；照專案負責人的描述只保留捏合（與 Ctrl + 滾輪），所以關掉（`zoomActivationKeyCode: null`） |
| DS | `docs/ui/components/TopologyCanvas.md` 的互動、`NotificationBell.md` 的徽章欄同步修改（專案負責人這次的要求即核准） |

| 項目 | 內容 |
| --- | --- |
| 測試 | 前端 `composables/topology.spec.ts` 加 1 項（`WHEEL_ZOOM` 的四個設定）。另在 Chromium 以模擬資料實測（不進 repo）：一般滾輪時畫板的縮放不變、頁面往下捲；Ctrl + 滾輪時縮放改變、頁面不捲動；通知鈴七種徽章（含「失敗，設備未變更」）與標題之間至少 12px，寬螢幕與 480px 皆同 |

WP-5 後續修正已合併（PR #72，2026-12-14 12:39，main `a6790f7`）。

### WP-5 後續修正 2：頂欄標語與 favicon（2026-12-14 12:58）

專案負責人在 crx-dev 使用時反映（附截圖）：視窗窄時頂欄的「憑證派送與檢測平台」被壓成一字一行，窄的時候不顯示也可以；瀏覽器分頁的 favicon 標誌很不明顯。分支 `feat/ui-v2-wp5-followup2`，從 main `a6790f7` 開。

| 項目 | 內容 |
| --- | --- |
| 原因 | 頂欄的窄版規則用視窗寬度（≤ 640px）判斷，但側欄展開時頂欄比視窗窄約 300px。視窗 700～1250px 時標語被擠成一字一行；視窗 800～1000px 時右側按鈕甚至超出頂欄 |
| 頂欄 | 頂欄設為 CSS container（`crx-header`），改依頂欄本身的寬度讓位：≤ 920px 隱藏標語（標語一律單行）；≤ 780px 全域搜尋縮成小膠囊（原本視窗 ≤ 640px）；≤ 600px 使用者選單只留頭像、只留圖形標誌（原本視窗 ≤ 640px／480px）；≤ 340px 右側按鈕間距縮小、使用者選單不顯示箭頭 |
| favicon | 原本是透明底的漸層標誌，在分頁列上太細、太淡。比較過漸層方塊、白色方塊、深色方塊、桃紅圓形等方案後，由專案負責人在決定卡上選定（見下表）；預覽圖在專案檔案 `ui-restyle/wp5-followup/` |

| 編號 | 議題 | 決定 |
| --- | --- | --- |
| F-1 | 標誌放多大（專案負責人 13:15 要求 X 再大一點，13:18 在決定卡上選） | 放大 45%：標誌寬 40px（圖示 32px），外圈弧線兩端依底色形狀裁切（`clipPath`），讓中間的 X 在 16px 分頁上更明顯 |
| F-2 | 底色與位置（專案負責人 13:23～13:28 要求比較不漸層的桃紅圓形、X 往上移，以及方形與圓形，13:29 在決定卡上選） | 純色深桃紅 `#E0177F` 圓形，白色標誌上移 3px。原本建議的漸層圓角方塊（B）不採用 |

【判讀】：

| 議題 | 內容 |
| --- | --- |
| 隱藏而不截斷 | 專案負責人說窄時不出現也可以；把標語截成「憑證派送…」反而看不懂，所以直接隱藏 |
| 讓位的門檻 | 以實際量到的寬度決定：標語、搜尋框、頭像名稱與文字標誌都顯示時頂欄約要 900px，搜尋框完整顯示時約要 770px |
| 很窄的手機 | 視窗 390px 時按鈕剛好放得下；360px 以下右側仍會超出約 26px（側欄圖示列也佔寬度），這次不處理 |
| favicon 圖檔 | 標誌路徑沿用原本 favicon 的路徑，只改底色、填色、大小與裁切，所以由腳本產生後覆蓋 `docs/ui/assets/certrobox-favicon.svg` 與 `frontend/public/favicon.svg`（測試檢查兩者一致） |

| 項目 | 內容 |
| --- | --- |
| 測試 | 前端 `layout.spec.ts`「頂欄放得下」改為檢查新的 container 規則（container 名稱、標語單行與 920px、搜尋框 780px、頭像名稱與文字標誌 600px）。另在 Chromium 以模擬資料量測（不進 repo）：視窗 1440～390px 時右側按鈕都不超出頂欄，聚焦的搜尋框仍蓋住整個頂欄 |

WP-5 與兩次後續修正的實測：crx-dev 2026-12-14 18:09 全部通過（WP-5 14 項、後續修正 9 項、後續修正 2 10 項）；手動檢查（WP-5 8 項、後續修正 6 項、後續修正 2 4 項）專案負責人 2026-12-15 01:14 回報全部通過。

### 側欄子選單反白修正（2026-12-16）

專案負責人做 M5 WP-1 手動檢查時反映（附截圖）：側欄「推送紀錄」被選取時，反白的膠囊下緣被切掉。分支 `feat/ui-v2-sider-submenu-fix`，從 main `708fda9` 開。

| 項目 | 內容 |
| --- | --- |
| 原因 | UI v2 WP-2 把子項目的列高改成 34px（`.n-submenu-children .n-menu-item`），但 Naive UI 對群組裡每個項目內容另有 `height: var(--n-item-height)`（40px）。內容比列高多 6px：中間的子項目多出的部分落在下一列的間距裡看不出來；群組的最後一個子項目則被群組的 `overflow: hidden` 切掉下緣 6px。所有群組的最後一個子項目都有這個問題（例如「推送紀錄」「信任庫」） |
| 修正 | `App.vue` 讓子項目內容跟著列高（`.app-sider .n-submenu-children .n-menu-item-content { height: 100%; }`），膠囊高度 34px，文字也回到垂直置中。收合成圖示時子項目在浮出選單裡，不受這條規則影響 |
| 測試 | 前端 lint、build 通過，測試 421 項通過（樣式修正，沒有新增測試）。另在 Chromium 以模擬資料量測（不進 repo）：修正前「推送紀錄」內容 40px、列與群組 34px，下緣超出群組 6px；修正後內容、列與群組底線一致，淺色與深色主題的膠囊與外框都完整 |

合併與實測：已合併 PR #75（2026-12-16 01:09，main `13d6de7`）；crx-dev `crx-dev-ui-v2-sider-fix-check.sh` 5 項通過、手動檢查 4 項通過（專案負責人 2026-12-16 01:16 回報）。

## M5 業務服務（2026-12-15）

時間為台北時間。M5 開工計畫（`/start-milestone M5`，外部檔案 `M5-Start-Plan.md`，2026-12-11 依 main `3f11c1e` 撰寫）由專案負責人 2026-12-15 11:39 核准（AUTH-M5，卡片「依建議核准」）。依專案負責人 2026-12-11 的排序，閒置登出（PR #64）與 UI v2（PR #65～#73）先完成，M5 從 main `926099f` 開始。

### 範圍與順序

- 依 04 §3 M5：FortiGate SSL VPN／captive portal、Palo Alto（單機與 Panorama）、FortiWeb、FortiADC，以及模式 B 客戶端 crx-agent；另加指定由哪個 agent 檢測（M4-Q04）與評估 crx-agent 獨立 package（D3）。
- 先做：WP-1 綁定的範圍參數 → WP-2 FortiWeb（專案負責人指定第一優先）→ WP-3 FortiGate SSL VPN／認證憑證與 VDOM。Palo Alto、FortiADC、模式 B 留在 WP-3 之後；Aruba（M6）是否提前，在 WP-3 完成後決定（M5-Q13）。
- 不做：Aruba MM／MD、FortiAnalyzer、ClearPass（M6）；Ubuntu／AlmaLinux、F5、Check Point、Windows IIS（整個系統完成後）；模式 C、推送計畫與自動推送（M7）。

### 前置決策（AUTH-M5）

| 編號 | 決定 |
| --- | --- |
| M5-Q01 VDOM、Server Policy 放在哪裡 | **放在綁定**（範圍參數），依設備與服務定義格式。一台設備＝一個目標，帳密、指紋釘選、鎖定與「同一目標同時只跑一個工作」都只有一份。★ 設計 v5 L132 把「VDOM / vsys / 節點等參數」放在目標上，與本決定不同，需同步回設計文件 |
| M5-Q02 範圍參數怎麼交給 Connector | `TargetInfo` 加欄位 `scope`（預設空）。**Connector 的方法與簽章不變**（M4-Q01）；這是介面的資料欄位變更，經專案負責人核准 |
| M5-Q03 綁定唯一鍵 | `(target_id, service)` 改為 `(target_id, service, scope)` |

其餘待決事項（M5-Q04～Q14：FortiWeb 帳密與服務、同名物件沿用、從設備移除、FortiGate VDOM 匯入位置、實驗室設備等）在各 WP 開始前決定，見開工計畫。

## M5 WP-1：綁定的範圍參數（2026-12-15）

範圍：M5 的第一個工作包。專案負責人 2026-12-15 11:42 授權（AUTH-WP-1，W1-a～W1-f 依建議，外部檔案 `WP-1-Plan.md`）。分支 `feat/m5-wp1-binding-scope`，從 main `926099f` 開。只有共用機制：**沒有登記任何有範圍的服務**，Proxmox VE 與 FortiGate `management` 的行為不變；第一個有範圍的服務是 WP-2 的 FortiWeb。

### 決定（AUTH-WP-1）

| 編號 | 決定 |
| --- | --- |
| W1-a | 範圍放在工作協定的 `TargetSpec.scope`：push、cleanup、remove 三種工作都經它帶到 agent，agent 交給 Connector 的 `TargetInfo.scope` |
| W1-b | 唯一鍵直接用 `(target_id, service, scope)`：PostgreSQL 的 JSONB 依內容比較，鍵的順序不影響。【與開工計畫的差異】開工計畫寫另存 `scope_key` 欄位，這樣做不需要 |
| W1-c | 範圍建立後不能修改；要換位置就刪除綁定再新增（同服務的規則）。改了範圍，設備上舊位置的憑證與延後清理會對不上 |
| W1-d | 推送紀錄存工作當時的範圍（`push_job.scope`），綁定刪除後仍看得出推到哪裡 |
| W1-e | 最多 8 個鍵；值只能是字串（最長 64）、整數、布林；不能有機密欄位；管理介面服務不能有範圍（指紋釘選只有一份） |
| W1-f | 沒有設備用到時，自動測試以只在測試中使用的設備定義驗證 |

### 內容

| 位置 | 變更 |
| --- | --- |
| migration `0020`（`0019` 已用於閒置登出） | `binding.scope` JSONB NOT NULL 預設 `'{}'`，CHECK 必須是物件；唯一鍵改 `uq_binding_target_id_service_scope`；`push_job.scope` JSONB NOT NULL 預設 `'{}'`。downgrade：有非空範圍的綁定時拒絕 |
| `app/connectors/base.py`（**介面，M5-Q02**） | `TargetInfo.scope`，預設空 |
| `app/connectors/devices.py` | `DeviceDefinition.scopes`（每個服務的 pydantic 格式），登記時檢查 W1-e；`validate_scope()`（沒有格式的服務只接受空範圍） |
| `app/agent/protocol.py`（**工作協定 v1 擴充，相容**） | `TargetSpec.scope`（最多 8 個鍵，字串最長 64）；沒有這個欄位的舊訊息照常解析 |
| `app/agent/runner.py` | 組 `TargetInfo` 時帶入範圍（三種工作）；回滾邏輯不變 |
| `app/push/run.py`、`service.py`、`sweep.py` | 工作訊息帶綁定的範圍；建立工作時存 `scope`；`push.complete`、重試、延後清理的稽核加 `scope` |
| API | `POST /api/targets/{id}/bindings` 收 `scope`，格式錯誤 422 `binding_scope_invalid`（只列欄位名，不回顯輸入）；同服務同範圍 409 `binding_service_taken`；`PATCH` 帶 `scope` 422（W1-c）；綁定、推送紀錄、通知、拓撲圖回傳 `scope`；`GET /api/device-kinds` 多 `scopes`（每個服務的 JSON Schema） |
| 稽核 | `binding.create`／`update`／`delete`／`check`、`push.request`、`push.complete` 的 details 加 `scope`（公開值） |
| 畫面 | 新增綁定時，有範圍的服務依 JSON Schema 顯示欄位（沿用 `DeviceFormFields`，標籤用 `targets.fields.<名稱>`）；有範圍的服務可以重複選；修改綁定時範圍唯讀並說明不能改；推送目標的綁定、憑證明細的綁定、推送紀錄、工作明細、立即推送對話框、通知鈴、拓撲圖在服務後面顯示範圍，例如「SSL VPN（VDOM: root）」 |

### 與計畫的差異【判讀】

- W1-b 不另存 `scope_key`（見上表）。
- 計畫寫範圍欄位的翻譯放 `targets.scopeFields.<名稱>`；實作沿用 `targets.fields.<名稱>`，因為共用的 `DeviceFormFields` 用這個位置，範圍與參數同名時（例如 `vdom`）用同一個翻譯。

### 測試

- `tests/test_binding_scope.py`（6 項）：
  - `validate_scope`：多餘欄位、型別、必填、超長、沒有格式的服務帶範圍，錯誤只列欄位名；
  - 設備定義登記時拒絕：管理介面服務有範圍、不存在的服務、`SecretStr`、沒有禁止多餘欄位、選填 `None`、沒有欄位；
  - 工作協定：`TargetSpec.scope` 與舊訊息、上限；
  - API：`/api/device-kinds` 的 `scopes`；同服務不同範圍並存、相同範圍 409、格式錯誤 422 不回顯、PATCH 不能改範圍、另一客戶 404、稽核（成功與失敗，不含被拒的值）；
  - 端到端：立即推送後 Connector 收到的 `TargetInfo.scope`、`push_job.scope`、推送紀錄 API、`push.request`／`push.complete` 稽核。
- `tests/test_cli_and_migrations.py`：`0020` 的 upgrade／downgrade，有範圍的綁定時 downgrade 拒絕；模型與 migration 沒有差異。
- `tests/agent_fixtures.py`：假 Connector 記下每個工作的 `TargetInfo.scope`。
- 前端：`serviceAvailable`（有範圍的服務不會用完）、`scopeText`；既有測試的假資料補 `scope`／`scopes`。
- 結果：`pytest -m "not lab"` 1431 項通過；另有 2 項在雲端開發容器失敗，main `926099f` 上同樣失敗，與本 WP 無關（容器用 PostgreSQL 16 加上 `uuidv7()` 替代函式，排序規則與 CI 的 PostgreSQL 18 不同）。前端 lint、typecheck、build 通過，測試 421 項通過。

### 合併與實測

- 已合併 PR #74（2026-12-15 15:09，main `708fda9`），CI 全部通過（後端用 PostgreSQL 18，上面 2 項環境差異在 CI 通過）。
- crx-dev `crx-dev-m5-wp1-check.sh`（2026-12-16 00:25）：12 項全部通過。migration `0020` 正常；既有 2 個綁定與 7 筆推送紀錄都帶 `scope: {}`；`management` 服務帶範圍 `vdom` 回 422 `binding_scope_invalid` 並寫失敗稽核，沒有建立任何東西；後端 42 項、前端 421 項測試通過。
- 手動檢查 5 項通過（專案負責人 2026-12-16 00:25 回報）；檢查時發現側欄子選單反白被切掉，另案修正（見「UI v2」的側欄子選單反白修正）。

### 已知限制

- 沒有任何設備用到範圍，畫面上看不到範圍欄位；WP-2 FortiWeb 登記第一個有範圍的服務後，才能在 crx-dev 實際操作。
- 範圍的值是公開資料（稽核、推送紀錄、畫面都會顯示），設備定義不能把機密放進範圍。

## M5 WP-2：FortiWeb Connector（2026-12-16）

範圍：M5 的第二個工作包，專案負責人指定的第一個設備。專案負責人 2026-12-16 09:12 授權（AUTH-WP-2，卡片「依建議授權」，W2-a～W2-i 依建議，外部檔案 `WP-2-Plan.md`）；W2-j 於 2026-12-17 13:09 決定。分支 `feat/m5-wp2-fortiweb`，從 main `13d6de7` 開。設備說明、API 清單與驗證狀態見 `docs/connectors/fortiweb.md`。

### 決定（AUTH-WP-2）

| 編號 | 決定 |
| --- | --- |
| W2-a（M5-Q04）帳密 | FortiWeb REST API 沒有 API Token，每個請求帶 `{"username","password","vdom"}` 的 Base64。帳密格式 `username`＋`password`（`SecretStr`）；專用管理員、最小權限設定檔、信任主機只填 agent 位址；先比對釘選的指紋才送帳密。外洩的是密碼而不是可撤銷的 Token，列在說明檔 |
| W2-b（M5-Q05）服務與範圍 | `management`（無範圍）、`server_policy`（`policy`）、`sni`（`sni`＋`domain`）。多憑證與 Let's Encrypt 的 policy／SNI 成員回 `device_unsupported`，不改設備 |
| W2-c 中繼 CA | 中繼匯入設備的中繼 CA 庫；每個上傳的物件建一個同名的中繼 CA 群組，綁定時與憑證一起換 |
| W2-d（M5-Q06）ADOM | 不支援，`vdom` 固定 `root` |
| W2-e（M5-Q07）同名物件 | 同名物件有 CertRoboX 標記、而且是同一張憑證就沿用，不重新上傳；否則拒絕。WP-3 FortiGate 也套用 |
| W2-f（M5-Q08）從設備移除 | 只有 `management`（換回 `defaulthttpscert`）；`server_policy`、`sni` 沒有出廠憑證，刪綁定只刪平台紀錄。**2026-12-18 由 W2b-b 修訂**：`server_policy`、`sni` 在憑證已沒有人使用時可以刪除（見「M5 WP-2b」） |
| W2-g 管理介面憑證 | 匯入管理介面憑證庫再改用；指紋釘選沿用 M4-Q16（工作期間接受新舊指紋，成功後換釘新指紋） |
| W2-h 部署模式 | 只驗證反向代理模式 |
| W2-i 實驗室準備 | 兩台各一條測試 policy 與一個 SNI 設定（外部檔案 `FortiWeb-Lab-Prep.md`；專案負責人用自己的名稱建立，例如 `policy_162`、`SNI_172.16.0.162`） |
| W2-j 管理介面服務的權限（2026-12-17 13:09，卡片「三項都做」） | 唯讀診斷發現管理介面憑證庫（`system admin-certificate`）要 `admingrp` 讀寫，這個權限也能管理管理員帳號。決定：保留 `management` 服務，`crx-api` 設定檔加 `admingrp` 讀寫，風險由專案負責人接受；不用 `management` 服務的設備可以不給 |

### 唯讀診斷結果（D-0，2026-12-16～17）

`fwb-lab-diag.py`（只送 GET，先確認管理憑證指紋才送帳密）在 FortiWeb 7.6.11（10.16.0.161）與 8.0.8（10.16.0.162）跑了 v1～v5：

- 認證標頭照 W2-a 可用；權限不足回 HTTP 421。
- 管理介面憑證是 `cmdb/system/global` 的 `https-certificate`，出廠名稱 `defaulthttpscert`（不是 CLI 文件的 `defaultcert`）；中繼群組在 `https-intermediate-certificate`。
- 兩台 VM 出示的出廠管理憑證完全相同（SHA-256 `B0:DB:FF:67:…:66:FF:5E`）：釘選出廠憑證無法分辨設備，列在說明檔。
- `system/certificate.local` 的 PEM 只有 8.0.8 回傳；7.6.11 只有序號、簽發者、主體。中繼 CA 庫（`system/certificate.intermediateca`）也沒有 PEM，名稱由設備指定（`Inter_Cert_<n>`）。
- cmdb 清單有 `q_ref`（被參照次數）；`cmdb/system/certificate.local`、`admin-certificate.local` 的回應含 `private-key`、`passwd` 欄位（遮罩值）。
- `admingrp` 讀寫之後，`cmdb/system/admin-certificate.local`／`.intermediate-ca`／`.intermediate-ca-group` 都可讀；`system/admin-certificate.*` 回 500。

### 實作判讀【判讀】

- 憑證以 `json_cert` 匯入時，私鑰以 PKCS#8 加上隨機一次性密碼（AES-256）加密後送出，密碼放 `passwd`；不送未加密的私鑰。
- 判斷某個名稱是不是同一張憑證：有 PEM 用 SHA-256，沒有（7.6.11）用序號＋CN 出現在主體／簽發者。推送後的 TLS 確認仍是最後判準。
- `management` 的 `read_binding` 指紋取自已釘選連線上設備出示的憑證（管理介面庫不提供憑證內容）；綁的是出廠憑證時 `details` 帶 `default_fingerprint`（R-d）。
- 管理介面庫的中繼 CA 自己命名 `crx-ca-<SHA-256 前段>`，以名稱找已存在的；policy 庫的中繼 CA 名稱由設備指定，以上傳前後清單的差異與序號找出。
- 中繼 CA 不刪除；群組不寫標記（診斷沒有看到註解欄位），清理只刪與有標記的憑證同名、`q_ref` 為 0 的群組。cleanup 只刪有標記、沒被參照、不在保留清單也不是目前綁定的憑證。
- `sni` 的 `domain` 要與 SNI 成員的網域完全相同（含正規表示式的寫法），不做比對展開；成員重複或找不到回 `device_invalid_params`。
- policy 沒開 SSL 回 `device_unsupported`。
- 管理介面庫的匯入路徑（`POST cmdb/system/admin-certificate.local`、`.../admin-certificate.intermediate-ca`）沒有文件，是推測；已請專案負責人從 GUI 抓請求比對，實機測試前修正。（PR #76 之後：設定 API 規格證實這兩個路徑，見下方「依設定 API 規格修正」。）

### 內容

| 位置 | 變更 |
| --- | --- |
| `app/connectors/fortiweb.py`（新增） | Connector 與設備定義（`DEFINITION`：帳密、預設埠 443、三種服務、`scopes`、`management_service`、出廠物件 `defaulthttpscert`）。介面方法不變 |
| `app/connectors/devices.py` | 登記 `fortiweb` |
| 前端 i18n | `targets.kinds.fortiweb`、服務 `server_policy`／`sni`、欄位 `username`／`password`／`policy`／`sni`／`domain` 與說明。畫面由 `/api/device-kinds` 產生，不用改 |
| `lab/inventory.example.yaml` | `fortiweb` 範例（不含帳密） |
| `docs/connectors/fortiweb.md`（新增）、`.claude/rules/connectors.md` | 設備說明；Connector 清單加 FortiWeb |

### 測試

- `tests/fortiweb_fake.py`：模擬 FortiWeb（管理埠與 policy 的 HTTPS 服務兩個 TLS 監聽、兩個憑證庫、中繼 CA、群組、policy、SNI、權限不足 421、綁定不生效、換憑證時斷線）。
- `tests/test_fortiweb_connector.py`（34 項）：登記與格式；`read_binding`（含 7.6.11 沒有 PEM）；範圍不存在或不支援時不寫設備；上傳、標記、群組、同名沿用與拒絕、已知中繼不重送；綁定、回滾、綁定不生效；清理；先釘選才登入；錯誤對照；agent 四種情境（`server_policy`、`sni` 各一次）；`management` 的讀取、上傳與綁定、斷線、四種情境、從設備移除、拒絕移除不是自己的物件。
- `tests/test_push_fortiweb.py`：經中控台 API 建立目標與帳密、讀取指紋、範圍格式錯誤 422、`server_policy` 與 `sni` 綁定推送（`sni` 沿用同名物件）、`management` 推送後釘選換成新指紋、從設備移除後回到出廠、稽核不含密碼。
- `tests/test_fortiweb_lab.py`（`@pytest.mark.lab`，8 項，未執行）：四種情境、SNI、管理介面（含從設備移除）；只接受實驗室網段；支援 `CRX_LAB_RECORD`。
- 既有測試：設備種類清單加 `fortiweb`。

### 已知限制

- 寫入路徑尚未實機驗證；`pytest -m lab tests/test_fortiweb_lab.py` 等專案負責人執行。實機錄製的 fixtures 與重播測試另開 PR；去敏腳本要補 `serialNumber` 鍵名。
- 帳密是管理員密碼；`management` 服務需要 `admingrp` 讀寫（W2-j）。
- 出廠管理憑證各台相同。

### 合併

- 已合併 PR #76（2026-12-17 15:19，main `9f69b3b`），CI 全部通過。crx-dev 實測 `crx-dev-m5-wp2-check.sh` 12／12 通過（2026-12-17 16:34，在 `9f69b3b` 與 `ecf1025` 各跑一次）；PR #76 的 9 項手動檢查專案負責人 2026-12-18 10:02 確認全部通過。

### HA 保護（2026-12-17）

專案負責人 2026-12-17 15:02 提出：FortiWeb 要考量 HA 架構（兩台設備的管理位址各自獨立、服務 IP 共用、憑證會同步）。Fortinet 文件：設定（含憑證、私鑰、server policy、SNI）由主機同步到其他成員，設定只能在主機改，送到次機的 API 可能失敗或被蓋掉；`GET system/status.hastatus` 的 `cfg_sync_state` 主機為 `In sync`、次機為 `Secondary`。分支 `feat/m5-wp2-fortiweb-ha`，從 main `9f69b3b` 開。

| 編號 | 決定 |
| --- | --- |
| W2-k HA（2026-12-17 15:53，卡片「先加保護，完整 HA 另開 WP」） | WP-2 只加保護：Connector 在 `read_binding`（推送、移除、清理工作都先讀綁定，之後才寫入）先查 `system/status.hastatus`，是次機就 `device_rejected`，設備不變；回 404 視為單機。一組 HA＝一個目標，位址填主機的管理位址，主備切換後手動改位址並重新釘選。完整 HA（目標記多個管理位址、自動找主機、推送後確認同步、管理介面憑證是否同步）另開 WP，與 FortiGate、FortiADC、Palo Alto 的 HA 一起設計；要改 Connector 介面與工作協定，需要核准，也需要同版本的 HA 實驗室 |

測試：`tests/fortiweb_fake.py` 加 `ha_state`；`test_fortiweb_connector.py` 加 5 項（單機與主機照常推送；`server_policy`、`sni`、`management` 在次機都 `failed_unchanged`、`device_rejected`，沒有任何寫入）。實機：實驗室沒有 HA；單機時 `system/status.hastatus` 的回應待唯讀診斷 v6 確認。

### 依設定 API 規格修正（2026-12-17）

專案負責人 2026-12-17 15:56 提供 Fortinet 的設定 API 規格（Swagger 2.0，`/api/v2.0/cmdb`；FortiWeb 7.6.0 與 8.0.0 各三個檔：system、waf、wad），存在專案檔案，不放進 repo。比對結果與修正（同一分支 `feat/m5-wp2-fortiweb-ha`）：

| 項目 | 規格 | 修正 |
| --- | --- | --- |
| 管理介面庫匯入 | 兩版都有 `POST cmdb/system/admin-certificate.local`（`data`：`name`、`type`、`status`、`comment`、`flag` 字串、`certificate`、`private-key`、`passwd`）與 `POST cmdb/system/admin-certificate.intermediate-ca`（`name`、`certificate`） | 與 PR #76 的做法相同，不再需要 GUI 抓請求；`flag` 補上 `"0"` |
| policy 庫的憑證 | 兩版都有 `POST cmdb/system/certificate.local`（欄位同上，`flag` 是整數、另有 `is-hsm`）；`json_cert` 只在 7.6.0 規格出現，欄位寫 `password`，與技術文章的 `passwd` 不同，8.0.0 規格沒有 | 【判讀】改用兩版都有的 `cmdb/system/certificate.local`，兩個憑證庫寫法一致 |
| policy 庫的中繼 | 兩版都有 `POST cmdb/system/certificate.intermediate-certificate`（`name`、`certificate`）；7.6.0 另有 `json_inter_ca` | 【判讀】不再用 multipart 上傳與前後清單比對，改成與管理介面庫相同：自己命名 `crx-ca-<SHA-256 前段>`，用名稱找已存在的；已有同一張（例如手動匯入的 `Inter_Cert_1`）仍以序號＋主體比對後沿用 |
| `system/global` | `https-certificate`、`https-intermediate-certificate` | 不變 |
| HA | `cmdb/system/ha`（`mode`、`priority`、`override`、`ha-mgmt-interface`、`ha-mgmt-status` 等）；`system/status.hastatus` 是監控 API，不在設定規格內 | 不變；完整 HA 的 WP 再用 |
| server policy、SNI 成員 | 規格檔沒有 server-policy 模組；SNI 成員路徑沒有列出 | 不變（讀取已經唯讀診斷驗證） |

測試：模擬 FortiWeb 改用上面的路徑（移除 multipart）；`test_fortiweb_connector.py` 改寫中繼與匯入的檢查並加 1 項（自己的中繼以名稱找到，不重複上傳），共 40 項。

合併：PR #77（HA 保護與依規格修正）2026-12-17 16:25 由專案負責人合併，main `ecf1025`。唯讀診斷 v6（2026-12-17 16:34）：兩台單機的 `system/status.hastatus` 都回 200、`cfg_sync_state` 為 `Standalone`，保護不會擋住單機，不需要修正。

### 實驗室寫入測試與匯入修正（2026-12-18）

專案負責人 2026-12-18 10:02 回報：推送 `wp5-aia-crx-dev-test-6e1990` 到 FortiWeb-7611 的 `policy_161` 失敗，`POST cmdb/system/certificate.intermediate-certificate` 回 HTTP 500。專案負責人在兩台實驗室設備跑寫入測試（外部檔案 `fwb-lab-write-probe.py` v1、v2：只建立 `crx-probe-*` 測試物件、不綁定、結束時刪除，確認剩下 0 個）。分支 `feat/m5-wp2-fortiweb-import-fix`，從 main `ecf1025` 開。

| 項目 | 結果（7.6.11 與 8.0.8 相同） | 修正 |
| --- | --- | --- |
| `cmdb` 建立憑證與中繼（policy 庫、管理介面庫） | 一律 HTTP 500、errcode -7721「This certificate is invalid」；PEM、base64、私鑰加密或不加密都一樣（含那張憑證真正的中繼 `CRX-WP5-Test-Issuing`） | 【判讀】不再用（規格有列出，但設備不接受） |
| `POST system/certificate.json_inter_ca {name, certificate}` | 成功，名稱照我們給的，序號相同，cmdb 清單看得到、可以刪除 | policy 庫的中繼改用這個 |
| `POST system/certificate.local.json_cert {name, certificate, private-key, password}` | 成功（私鑰加密，密碼欄位 `password`；用 `passwd` 回 500）；cmdb 清單看得到，`q_ref` 0，序號相同 | policy 庫的憑證改用這個 |
| 標記 `PUT cmdb/system/certificate.local?mkey=` `comment`、群組建立與加入成員、刪除 | 都成功並讀回 | 不變 |
| 管理介面庫（`system/admin-certificate.json_inter_ca`、`.local.json_cert`，規格沒有，猜測） | 設備直接斷線 | 不變；**`management` 服務目前推不上去**（在 `upload` 以 `device_rejected` 失敗，設備不變），等專案負責人從 GUI 抓匯入請求後另案修正 |

測試：模擬 FortiWeb 照實機行為，policy 庫的 `cmdb` 建立一律回 500，新增 `json_cert`（`passwd` 回 500）與 `json_inter_ca`；`test_fortiweb_connector.py` 改為檢查走 JSON 上傳、不送 `cmdb` 建立，送出的欄位只有名稱、憑證與加密的私鑰（密碼不保留）。

合併：PR #79 2026-12-18 15:28 由專案負責人合併，main `fe4c252`。crx-dev 實測與重新推送的手動檢查待執行。

### 管理介面憑證庫的匯入（2026-12-18）

`management` 服務推不上去的修正。專案負責人 2026-12-18 14:42～14:45 在 FortiWeb GUI 用瀏覽器開發者工具擷取管理介面憑證（Admin Cert）的匯入請求（只看網址、方法與欄位名稱）：

- 憑證與私鑰：`POST system/admin.certlocal`，multipart，欄位 `type=PKCS12Certificate`、`password`，檔案 `certificateWithKeyFile`（PFX）。沒有名稱欄位，**物件名稱取自上傳的檔名**（去掉 `.pfx`，專案負責人確認）。
- 中繼 CA：`POST system/admin.inter_cert`，multipart，欄位 `type=localPC`，檔案 `uploadedFile`。

寫入測試 v3（外部檔案 `fwb-lab-write-probe-v3.py`，2026-12-18 15:31，兩台都通過）：中繼上傳後 FortiWeb 自己命名為 `Inter_Cert_<n>`（不用檔名）；AES-256 的 PFX 匯入成功、名稱等於檔名；`PUT cmdb/system/admin-certificate.local?mkey=` 寫標記、群組建立與加入成員、刪除都成功並讀回；GUI 正在用的憑證不變。分支 `feat/m5-wp2-fortiweb-admin-import`，從 main `fe4c252` 開。

| 項目 | 做法 |
| --- | --- |
| 憑證 | 憑證與私鑰在 agent 組成 PFX（PKCS#12，AES-256，隨機一次性密碼，用完即清），檔名 `<物件名稱>.pfx`，上傳後確認清單有這個名稱，再寫標記（與 policy 庫相同） |
| 中繼 | 一張一張上傳，上傳前後比對清單，新增的那一個名稱就是它；不是剛好一個就 `device_api_error`（「imported intermediate not found」）並刪除這次已上傳的 |
| 【判讀】中繼不去重 | 管理介面庫不提供中繼的內容（cmdb 的 `certificate` 是空的），無法判斷是否已有同一張，所以每次推送新版本都再上傳一份。沿用同名的標記物件時，改用它同名群組裡的成員，不再上傳；群組不在（例如手動刪除）才重新上傳 |
| 【判讀】失敗時的處理 | 中繼上傳後、群組完成前任何一步失敗，刪除這次上傳的中繼（盡力而為；已被群組使用的會被設備拒絕而留下） |
| 【判讀】清理 | 管理介面庫刪除同名群組後，再刪掉該群組原本的成員中 `q_ref` 為 0 的中繼（它們是隨那張憑證上傳的；仍被其他群組使用的不刪）。policy 庫的中繼仍不刪 |

`cmdb` 建立（`POST cmdb/system/admin-certificate.local`、`.../admin-certificate.intermediate-ca`）不再使用。Connector 介面不變；`_call` 多了 multipart（`form`、`files`）的送法。

測試：模擬 FortiWeb 的管理介面庫 `cmdb` 建立改為回 500，新增 `system/admin.certlocal`（解開 PFX、名稱取自檔名、同名回 500）與 `system/admin.inter_cert`（自動命名 `Inter_Cert_<n>`），中繼清單帶 `q_ref`、可以刪除；`test_fortiweb_connector.py` 改寫管理介面上傳的檢查（走 GUI 的兩個上傳、不送 `cmdb` 建立、第二個版本再上傳一份中繼），加沿用時用群組成員、匯入失敗時刪除剛上傳的中繼、清理時刪除孤兒中繼但保留仍被使用的（51 項）。實機：寫入測試 v3 驗證了各個呼叫；換上 GUI 憑證與完整推送流程待實機推送確認（手動檢查見 PR）。

合併：PR #80 2026-12-18 17:36 由專案負責人合併，main `21d5310`。crx-dev `crx-dev-m5-wp2-admin-import-check.sh`（2026-12-19 00:51）：6 項全部通過。手動檢查（2026-12-19 01:38）：1、2、4 項通過（FortiWeb-7611 推送成功，`Inter_Cert_2` 與同名群組正確）；第 3 項 FortiWeb-808 的推送其實是「回滾失敗」並鎖定目標，見下一節；第 5 項換回 `defaulthttpscert` 成功，但清理因指紋不符停下，物件留在設備上，原因是 WP-2 已知的限制（FortiWeb 只有在出廠憑證本來就綁著時才回報它的指紋，R-d），修正待查出 GUI 讀取管理介面憑證內容的請求。

### 換管理介面憑證後等 HTTPS 服務恢復（2026-12-19）

專案負責人 2026-12-19 01:12 對 FortiWeb-808 的 `management` 推送：上傳成功，「套用憑證」送出後 1.3 秒重新讀設定被拒（`device_unreachable`），2 秒後的確認連線被切斷，5 秒後的回滾也連不上，回滾後確認不符（設備上其實已是新憑證），目標鎖定。原因：換 GUI 憑證後 FortiWeb 重啟 HTTPS 服務，連線被拒或被切斷一段時間；Connector 沒有等。專案負責人提出可能與 Fortinet 換憑證後踢掉登入 session 有關；Connector 每個請求都帶帳密、不用 session，真正的影響是服務重啟。分支 `feat/m5-wp2-fortiweb-gui-restart`，從 main `21d5310` 開。

| 項目 | 做法 |
| --- | --- |
| 送出後 | `management` 的 `bind`／`rollback` 先等 10 秒，再每 2 秒讀一次 `cmdb/system/global`，連續兩次都有回應才比對；最多再等 90 秒，逾時 `device_timeout`（「management interface did not answer after the change」）。連不上、逾時、連線被切斷都視為還在重啟 |
| 送出時 | 連線建立不起來（什麼都沒送出）時在 90 秒內重試，涵蓋綁定失敗後馬上回滾 |
| 不變 | 讀到不在釘選中的憑證（`device_trust_failed`）仍視為設定已換掉；`server_policy`、`sni` 不受影響（不會重啟管理介面）|
| 【判讀】時間 | 10 秒、2 秒、90 秒是建構參數（`gui_settle`、`gui_poll`、`gui_wait`），依 Proxmox 重新載入的做法（M4，PR #59、#60）；實機只觀察到至少 7 秒，之後依實機推送調整 |

測試：模擬 FortiWeb 加 `restart_on_bind`（換 GUI 憑證後丟掉接下來幾個請求）；`test_fortiweb_connector.py` 加 4 項（推送等服務恢復後成功、回滾等服務恢復後成功、送出設定時連不上會重試、一直沒恢復時 `device_timeout`）。實機：待 FortiWeb-808 重新推送確認。

合併：PR #81 2026-12-19 02:13 由專案負責人合併，main `ae44e2c`。crx-dev `crx-dev-m5-wp2-gui-restart-check.sh`（2026-12-21 09:14）：6 項全部通過。手動檢查（2026-12-21 09:23）：1～3 項通過（FortiWeb-808 重新釘選、解除鎖定後 09:07 推送成功，套用步驟 15.3 秒；FortiWeb-7611 09:13 推送成功，13.9 秒）；第 4 項（選做的故障注入）畫面上沒有入口，略過，由自動測試涵蓋。

### 8.0.8 的「Update」不採用（2026-12-21）

專案負責人提出 FortiWeb 8.0.8 的憑證多了「Update」（原地更新同一個物件），問能否改用它，就不用刪舊憑證。2026-12-21 00:45 在卡片選「維持現在做法」：

- 每個版本仍上傳成新的物件、換綁定，舊物件由延後清理刪除（保留目前與前一版，`push_cleanup_days` 預設 30 天）。
- 不採用的原因：原地更新會同時影響所有參照同一物件的 policy／SNI（影響範圍不只這個綁定）；回滾要再把舊內容上傳一次，無法只換回綁定；也違反「上傳不覆蓋既有物件」（`.claude/rules/connectors.md`）。
- 「Update」列為之後的想法，不在 M5 範圍。

## M5 WP-2b：FortiWeb 讀取設備與移除（2026-12-18）

範圍：專案負責人 2026-12-18 10:02 確認 PR #76 的手動檢查全部通過後提出四項：N1 Server Policy 從設備讀取後用下拉清單選、N2 SNI 也是、N3 顯示每個 SNI 有沒有被 Server Policy 套用、被哪個套用、N4 刪除 Server Policy／SNI 綁定時也能「從設備移除這張憑證」，但要先確認沒有被使用。專案負責人 2026-12-18 10:12 核准計畫（AUTH-WP-2b，卡片「照計畫做 WP-2b」，外部檔案 `WP-2b-Plan.md`），包含 Connector 介面的變更。分支 `feat/m5-wp2b-fortiweb-discovery`，從 main `ecf1025` 開。

同一天回報的推送失敗（`POST cmdb/system/certificate.intermediate-certificate` 回 HTTP 500）不在這個 WP，等實驗室寫入測試的結果後另開修正 PR。

### 決定（AUTH-WP-2b）

| 編號 | 決定 |
| --- | --- |
| W2b-a 讀取設備（N1～N3） | Connector 介面加**選用**方法 `inventory(target) -> DeviceInventory`（`SupportsInventory` Protocol、`inventory_of()`；設備定義 `inventory=True`）：唯讀列出每個服務可綁定的範圍（`ScopeOption`：`scope`、`details`、`used_by`、`unsupported`）與憑證物件（`InventoryObject`：`name`、`managed`、`references`、`used_by`）。工作協定加工作類型 `discover`（步驟 `policy`、`inventory`），結果帶 `inventory`。中控台存最後一次讀取（新表 `target_inventory`，migration `0021`）。`POST /api/targets/{id}/inventory` 需要 `target.manage`、寫稽核 `target.discover`；`GET` 只是讀取，不稽核。新增綁定時可從下拉清單選，選了會填入範圍欄位，欄位仍可手動修改；沒有開 SNI 的 policy 使用的 SNI 會提示 |
| W2b-b 移除（N4，修訂 W2-f） | 設備定義加 `remove_when_unused`（FortiWeb：`server_policy`、`sni`）。移除工作不改動 policy／SNI 的設定，只確認「這個綁定已不再使用這張憑證、設備上也沒有其他地方使用」才以 `cleanup(keep=[])` 刪除；不自動解除綁定。中繼 CA（`crx-ca-*`）保留 |
| W2b-c 刪除前確認 | `GET /api/bindings/{id}/removal` 依最後一次讀取回答能不能刪（`still_bound`／`still_used`）；不能刪時對話框的勾選停用，可以在對話框「從設備重新讀取」。移除工作在設備上再確認一次，前置確認只是提示 |

### 實作判讀【判讀】

- `discover` 是同步的：API 經 worker 的 egress 工作（`target_inventory_read`，與讀取指紋、綁定 SSL Check 相同的模式）送到 agent，最多等 90 秒，不建立推送工作紀錄。目標有進行中的推送工作時回 409 `push_in_progress`；讀取期間不擋推送。
- 只存最後一次成功的讀取（每個目標一筆），失敗不覆蓋；移除工作成功或被拒時，它在設備上讀到的內容也存成最新的讀取（`read_by` 為空）。
- 移除時刪除的物件＝這個綁定歷次推送上傳的物件名稱（最多 100 個，從推送工作的結果取）；`cleanup(keep=[])` 沿用一般清理的規則，也會刪掉同一個憑證庫裡其他有標記、沒有被參照的物件。
- 移除時 policy／SNI 已不存在：視為已解除（`remove_scope_gone`），繼續確認物件沒有被使用。物件都已不在設備上：成功（`remove_nothing_left`）。
- 綁定讀回的目前物件就是我們推送的（名稱或指紋相符）：拒絕 `remove_still_bound`，設備不變。物件仍有 `q_ref` 或被列為使用中：拒絕 `remove_still_used`。刪完仍在：`remove_not_deleted`（失敗，設備可能部分變更由清理規則保證只動未使用的物件）。
- 每張清單最多 500 筆、`used_by` 最多 20 個名稱、名稱最長 130 字元，超過就 `truncated`；不合格式的項目略過並標 `truncated`。`details` 只放名稱。
- 同一個 SNI 設定有兩個相同網域的成員時標 `duplicate_domain`（推送會回 `device_invalid_params`）。
- FortiWeb 的 `cleanup()` 在 `keep` 為空、範圍已不存在時不再報錯（移除時 policy 可能已被刪掉）。
- 解密目標帳密的程式仍只有 `app/push/run.py`（新的 `open_credential()`，讀取設備也用它；`tests/test_target_credentials.py` 的白名單不變）。

### 內容

| 位置 | 變更 |
| --- | --- |
| `app/connectors/base.py` | `ScopeOption`、`InventoryObject`、`DeviceInventory`、`SupportsInventory`、`inventory_of()`（選用方法；既有方法不變） |
| `app/connectors/devices.py` | `DeviceDefinition.inventory`、`remove_when_unused`（檢查服務存在、不與出廠物件重複、要有 `inventory`） |
| `app/connectors/fortiweb.py` | `inventory()`；設備定義 `inventory=True`、`remove_when_unused=(server_policy, sni)`；`cleanup()` 容許範圍已不存在 |
| `app/agent/protocol.py`、`runner.py` | 工作類型 `discover`、步驟 `inventory`、`InventoryRecord`；`RemovePayload.default` 可為空（沒有出廠物件時帶 `objects`）；`run_discover`、沒有出廠物件的移除流程與代碼 |
| `app/models/target.py`、`alembic/versions/0021_target_inventory.py` | `target_inventory`（`target_id` 主鍵、`tenant_id`、`data` JSONB、`read_at`、`read_by`；與目標一起刪除） |
| `app/push/inventory.py`（新增）、`run.py`、`service.py`、`app/egress/client.py`、`app/worker.py` | 讀取設備的 worker 工作；移除訊息帶上傳過的物件；存讀取結果；`removable()` |
| `app/api/routes/targets.py`、`target_schemas.py` | `GET`／`POST /api/targets/{id}/inventory`、`GET /api/bindings/{id}/removal`；`/api/device-kinds` 加 `inventory`、`remove_when_unused`，`removable_services` 含 `server_policy`、`sni` |
| 前端 | 新增綁定的下拉清單與「從設備讀取」；目標頁新卡片「設備上的 Server Policy 與 SNI」（兩張表，欄位設定 `target_inventory_policies`、`target_inventory_snis`）；刪除對話框的刪除前確認與重新讀取；i18n |
| `docs/connectors/fortiweb.md`、`.claude/rules/connectors.md` | 讀取設備與移除；介面加選用方法 |

### 測試

- `tests/test_fortiweb_connector.py`（49 項）：加讀取設備、次機拒絕、經 agent 讀取（只送 GET、需要釘選）、移除的 `remove_still_bound`／`remove_still_used`／刪除憑證與群組／policy 已不存在／都已不在設備上。
- `tests/test_push_fortiweb.py`：讀取設備的 API（成功、`acme-ro` 403、其他租戶 404、稽核成功與失敗、次機 502 `device_rejected`）、刪除前確認（`still_bound` → 可以刪）、移除工作被拒後成功、沒有帳密 422、進行中的工作 409。
- 前端：`composables/targets.spec.ts` 加 6 項；`pages.spec.ts` 的表格清單加兩個欄位設定。
- 實機：未驗證。手動檢查與 crx-dev 實測見 PR。

合併：PR #78 2026-12-18 13:21 由專案負責人合併，main `c20b407`。crx-dev `crx-dev-m5-wp2b-check.sh`（2026-12-18 15:31）：12 項全部通過；手動檢查 9 項待執行。

## M5 WP-2c：釘選指紋顯示主體、簽發者、到期日（2026-12-21）

範圍：專案負責人 2026-12-21 09:23 提出「管理介面憑證指紋」表只顯示 SHA-256，希望也顯示主體、簽發者、到期日，不必每次點進去看。09:27 在卡片選「釘選時一併存下」，09:29 核准計畫（AUTH-WP-2c，卡片「照計畫做」，P-a～P-g 都選 A，外部檔案 `Pin-Info-Plan.md`）。歸為 M5 期間的推送畫面改善，不是 Milestone 驗收項目。分支 `feat/m5-wp2c-pin-info`，從 main `ae44e2c` 開。

### 決定（AUTH-WP-2c）

| 編號 | 決定 |
| --- | --- |
| P-a 資料 | `target.tls_pin_info`（JSONB，預設 `{}`，CHECK 是 object，migration `0022`）：以指紋為鍵，值為 `subject`、`issuer`、`not_after`（ISO 8601 或 null）、`source`（`fetch`／`push`）。只存公開資訊 |
| P-b 寫入時機 | 讀取指紋：worker 回來後存這次讀到的每個指紋（只留目前的釘選＋這次讀到的）。釘選：只保留新清單的資料，不接受畫面送來的文字。推送換釘：新指紋的資料取自該憑證版本（同一個客戶）。移除後拿掉的指紋一併刪掉資料 |
| P-c 舊的釘選 | 沒有資料的指紋，回應時在目標所屬客戶的憑證庫找同指紋的版本補上（`source` 為 `library`，不寫回資料庫）；找不到就空白，畫面顯示「—（手動加入或尚未重新讀取）」。跨客戶不補 |
| P-d 畫面 | `TargetPinsCard` 加「主體」「簽發者」「到期日」欄（可用「欄位」隱藏），表格 key `target_pins` 不變 |
| P-e API | `TargetOut.tls_pin_info`：每個釘選一筆，順序與 `tls_pins` 相同；`PUT .../pins` 的 body 不變（多送欄位回 422） |
| P-f 稽核 | 不加新動作；`target.pins_fetch`、`target.pins_update`、推送的 `tls_pins` 紀錄仍只有指紋 |
| P-g 分類與 Git | M5 WP-2c，照 WP 的 Git 流程 |

### 實作判讀【判讀】

- 憑證庫補資料只用呼叫者**看得到**的憑證（`app/certs/scope.read_filter`）：Site 管理員看不到別的 Site 專用的憑證，那一列維持空白，以免從目標頁看出看不到的憑證名稱。計畫只寫「同一個客戶」，這是更嚴的做法。
- 到期顏色：API 依目標所屬客戶的到期規則（憑證清單相同的 Q-27 E2：門檻天數、緊急天數）算出 `expiry_status`（`expired`／`urgent`／`soon`／`valid`，沒有到期日為 null），畫面不自己算（沿用 `composables/certificateList.ts` 的原則）。到期日旁只在已過期、緊急、即將到期時加狀態徽章；有效的只顯示日期。計畫的 P-e 沒有列這個欄位，是為了做到 P-d 的到期顏色而加。
- 讀取指紋時，資料列只在 worker 回來後才鎖定（`SELECT … FOR UPDATE`），不在等待設備時鎖住目標。
- 主體、簽發者最多存 1024 字元；儲存的資料格式不對（不是物件、來源不是 `fetch`／`push`、日期無法解析）時當作沒有資料。
- 拓撲圖等不顯示釘選的回應只用儲存的資料，不查憑證庫、不算到期狀態。

### 內容

| 位置 | 變更 |
| --- | --- |
| `alembic/versions/0022_target_pin_info.py`、`app/models/target.py` | `target.tls_pin_info` 與 CHECK |
| `app/push/pin_info.py`（新增） | 儲存格式、修剪、讀取後合併、憑證庫補資料與客戶到期規則（`context()`）、回應列（`pin_rows()`） |
| `app/api/routes/targets.py`、`push.py`、`target_schemas.py` | 讀取指紋後存資料；釘選時修剪；`PinInfoOut`、`TargetOut.tls_pin_info`；目標清單、明細、修改、釘選、解除鎖定的回應帶憑證庫補資料 |
| `app/push/run.py` | 推送換釘時存版本的主體、簽發者、到期日；移除後刪掉拿掉的指紋的資料 |
| 前端 | `api/targets.ts` 的 `PinInfo`；`composables/targets.ts` 的 `pinRows()`、`pinExpiryWarning()`；`TargetPinsCard` 三個新欄位（指紋欄預設寬度 640 → 380，自動換行）；i18n `targets.pins.unknown` |

### 測試

- `tests/test_target_pin_info.py`（新增 10 項）：讀取後存資料、釘選後只留新清單、再次讀取只留目前釘選＋這次讀到的；PUT 多送 `tls_pin_info` 回 422；推送成功存版本資料、各推送結果的資料與釘選一致、移除後刪掉；憑證庫補資料（清單與明細都有、不寫回、Site 管理員看不到別的 Site 的憑證）；**跨客戶不補**（另一個客戶釘選同一個指紋也是空白）；格式不對的資料、到期狀態、長度與修剪的單元測試。
- `tests/test_cli_and_migrations.py`：migration `0022` 來回。
- 前端：`composables/targets.spec.ts` 加 3 項；其他測試的目標資料加 `tls_pin_info`。
- 實機：不需要（不連設備的新呼叫）。手動檢查與 crx-dev 實測見 PR。

合併：PR #82 2026-12-21 10:20 由專案負責人合併，main `128ef12`。crx-dev `crx-dev-m5-wp2c-pin-info-check.sh`（2026-12-21 10:39）：8 項必要檢查全部通過（pytest 22 項）；選用的前端測試步驟沒有輸出，是腳本的比對問題，不是測試失敗（腳本已修正）。6 項手動檢查通過（專案負責人 2026-12-21 10:39）→ WP-2c 完成。

## M5 WP-2d：實測回饋（2026-12-21）

範圍：專案負責人 2026-12-21 11:41 依 WP-2c 與換版測試提出的回饋（F-1～F-6），11:48 再加 F-7。11:50 在卡片選「照計畫，組織維持必選」核准計畫（AUTH-WP-2d，外部檔案 `WP-2d-Plan.md`）。歸為 M5 期間的改善，不是 Milestone 驗收項目。分支 `feat/m5-wp2d-feedback`，從 main `128ef12` 開。

### 決定（AUTH-WP-2d）

| 編號 | 決定 |
| --- | --- |
| F-1 FortiWeb 中繼 CA 群組名稱 | 新建的群組名稱改為 `<憑證物件名稱>_chaincagrp`，在 FortiWeb 的 CLI 設定中與憑證區分。物件名稱最長 35 字，群組最長 46 字，設定 API 規格（7.6.0／8.0.0）的上限是 63。WP-2d 之前建立、與物件同名的群組照樣重用與清理，不改名、不搬移 |
| F-2 拓撲圖卡片重疊 | 卡片先依預估高度排列，畫出後量實際高度重新排列並符合畫面，間距固定 |
| F-3 拓撲圖全螢幕 | 左下控制列加「全螢幕」（瀏覽器 Fullscreen API，畫板含小地圖與控制一起放大），Esc 或再按一次離開；瀏覽器不支援時不顯示。`docs/ui/components/TopologyCanvas.md` 一併修訂 |
| F-4 憑證清單每頁筆數 | 分頁加每頁筆數選擇 20／50／100／200（API 上限 200），寫進網址 `pageSize`；網址帶其他數值時改用預設 |
| F-5 推送設定畫面 | 「系統設定」加 `push_retry_minutes`（5～1440 分鐘）、`push_cleanup_days`（1～365 天）。M4 WP-2 已有這兩個設定與 API，但當時說「畫面在 WP-4」，之後沒有做，這次補上。範圍由後端檢查，畫面的上下限只是方便 |
| F-6 匯入時的組織 | 維持必選，不加預設組織、不記住上次選擇（專案負責人決定） |
| F-7 用語 | 見下一節 |

### 用語：「客戶」改稱「組織」（2026-12-21）

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| ★ 組織 | 畫面上的「客戶」一律改稱「組織」（組織與 Site、組織管理員、全部組織、整個組織共用、依組織門檻…）；en 為 Organization。README 與 `docs/ui` 一併改。程式內部命名不變（`tenant`、`tenant_admin`、`tenant.read`、`/api/tenants`、資料庫欄位、稽核動作與鍵名） | 專案負責人 2026-12-21 11:48 要求；與 2026-11-27「密碼規則」相同，只改顯示文字，不牽動 API、權限與既有稽核紀錄 |
| 本文件 | 本節以前的紀錄保留當時的「客戶」一詞，不改寫；兩者指同一件事（`tenant`） | 歷史紀錄不改 |

### 實作判讀【判讀】

- F-2：高度由 Vue Flow 量好的節點尺寸取得（`onNodesInitialized`），只有高度真的改變時才重新排列，避免反覆觸發；預估高度仍用於第一次畫面與清單。
- F-3：全螢幕的範圍是畫板（`.topology-canvas`），不是整個頁面，關聯清單不跟著放大。
- F-7：英文介面原本混用 tenant（例如「Same tenant」「shared tenant-wide」），一併改為 organization。程式註解中的 customer 一詞不改（不影響畫面）。
- 不是核心程式：FortiWeb 的清理只是群組名稱的對應，刪除條件（有 CertRoboX 標記、`q_ref` 為 0）沒有變。

### 內容

| 位置 | 變更 |
| --- | --- |
| `app/connectors/fortiweb.py` | `GROUP_SUFFIX`、`group_name()`、`_own_group()`；`upload()` 重用時找新名稱或舊的同名群組，新建用新名稱；`cleanup()` 刪除兩種名稱的群組 |
| 前端拓撲圖 | `composables/topology.ts` 的 `restack()`、`measuredHeights()`、`fullscreenRegion()`；`TopologyAutoLayout.vue`（新增）；`TopologyCanvas.vue`、`TopologyControls.vue` |
| 前端清單與設定 | `useListQuery.ts` 的 `PAGE_SIZES`、`offeredPageSize()`；`CertificatesView.vue`；`api/settings.ts`；`SettingsView.vue` 兩個欄位 |
| 用語 | `i18n/locales/zh-TW.ts`、`en.ts`；README；`docs/ui`（README、AppShell、GlobalSearch、KpiTile、NotificationBell、Toolbar、TopologyCanvas、`tokens.json` 的範例文字） |
| 文件 | `docs/connectors/fortiweb.md` 群組名稱；README 推送設定、每頁筆數、全螢幕 |

### 測試

- `tests/test_fortiweb_connector.py`：群組名稱改為新名稱；清理同時刪除舊的同名群組與新名稱的群組；新增「重用 WP-2d 之前建立的同名群組」（管理介面庫與 policy 庫）。
- 前端：`composables/topology.spec.ts`（依實際高度排列、全螢幕範圍）、`useListQuery.spec.ts`（每頁筆數）、`pages.spec.ts`（系統設定修改兩個推送設定；用語改為「組織」）、`StatusBadge.spec.ts`、`UserCreateDialog.spec.ts`。
- 實機：群組名稱的建立與刪除沿用已驗證的 API，只有名稱不同；手動檢查與 crx-dev 實測見 PR。

合併：PR #83 2026-12-21 12:21 由專案負責人合併，main `69a9a32`。crx-dev `crx-dev-m5-wp2d-feedback-check.sh`（2026-12-21 13:25）：8 項全部通過（pytest 60 項、vitest 438 項）。6 項手動檢查專案負責人回報通過，但同時附的拓撲圖截圖（12:45、12:46）中「綁定服務」卡片仍互相重疊：**F-2 實際沒有生效**，見下面的後續修正。

### 後續修正（2026-12-21）

範圍：專案負責人 2026-12-21 13:25 的回饋（分頁列放在右下角太遠；拓撲圖要的不是瀏覽器全螢幕，而是左側選單縮小、拓撲圖佔滿視窗）、13:26 的建議（加寬綁定服務卡片），加上截圖顯示的重疊。13:28 在卡片選「照計畫，分頁靠左」核准（外部檔案 `WP-2d-Followup-Plan.md`）。分支 `feat/m5-wp2d-followup`，從 main `69a9a32` 開。

| 編號 | 決定 |
| --- | --- |
| H-1 卡片重疊 | 原因：`@xyflow/vue` 2.1 的 `nodesInitialized` 事件傳回使用者節點，量到的尺寸在內部節點的 `measured`；WP-2d 讀的 `dimensions` 永遠是空的，所以從沒有依實際高度重排（單元測試用的是自己造的資料，沒有抓到）。改用 `getInternalNode(id).measured`，並在節點尺寸變動時再量一次。另依建議把「綁定服務」卡片加寬到 400px（DS `crx-node--wide`），憑證與裝置欄維持 300px |
| H-2 分頁位置 | 全部表格的分頁列移到表格下方靠左（頁碼 → 每頁筆數），用共用樣式。DS 設計原則 4 擴大為「內容區的動作、篩選、分頁與控制一律從左側開始，不放在最右邊或右下角」，例外：對話框底部按鈕、頂欄右側、數字欄靠右對齊；`DataTable.md` 的分頁列一併修訂 |
| H-3 拓撲圖放大 | 「全螢幕」改為「放大檢視」：左側選單暫時縮成圖示列，頁面標題、工具列與關聯清單隱藏，拓撲圖卡片佔滿頂欄以下的視窗；「還原」、Esc、側欄開關或離開頁面都會還原。暫時縮小不寫入個人偏好 `sidebar_collapsed`。拿掉瀏覽器全螢幕 |

【判讀】
- 放大檢視時按側欄開關：視為使用者自己要展開選單，先結束放大檢視再照開關的結果（並照原本的行為存成個人偏好）。
- 分頁列的總筆數沿用表格上方工具列的「共 N 張」，分頁列不另外顯示「顯示第 1–25 筆」。

內容：`components/topology/TopologyAutoLayout.vue`、`TopologyCanvas.vue`、`TopologyControls.vue`、`TopologyNodeCard.vue`；`composables/topology.ts`（`NODE_WIDTH` 依欄、`TopologyColumn.width`、`measuredHeights()` 讀 `measured`、`heightsChanged()`；拿掉 `fullscreenRegion()`）；`stores/canvasFocus.ts`（新增）；`App.vue`；`views/topology/TopologyView.vue`；`styles/app.css`（分頁靠左）；i18n `topology.enlargeView`、`restoreView`（取代 `fullscreen`、`exitFullscreen`）；DS `docs/ui/components.css`（`crx-node--wide`，`npm run tokens` 重新產生 `src/styles/components.css`）、`docs/ui/README.md`、`DataTable.md`、`TopologyCanvas.md`。

測試：`composables/topology.spec.ts`（依欄寬的欄位置、讀內部節點的 `measured`、高度沒變不重排）；`stores/canvasFocus.spec.ts`（新增，切換與選單縮小）。分頁位置與放大檢視的畫面由手動檢查（不用無頭瀏覽器）。

結果：WP-2d 後續修正已合併 PR #84（2026-12-21 14:14，main `a2fdf3d`）；crx-dev 實測 7 項通過、手動檢查 6 項通過（2026-12-21 14:35）。

## M5 WP-2e：拓撲圖「綁定服務」卡片（2026-12-21）

範圍：專案負責人 2026-12-21 14:35 的回饋（綁定服務卡片的設備名稱放到插頭圖示後面；SNI 卡片也寫出有沒有被 Server Policy 使用）與 14:42 的意見（範圍的寫法縮短）。14:42 在卡片選「照計畫做」核准（AUTH-WP-2e，外部檔案 `WP-2e-Plan.md`）。分支 `feat/m5-wp2e-topology-service-card`，從 main `a2fdf3d` 開。

同時回答 14:35 的問題：「已寫入，未能確認」是推送結果，代表憑證已寫入設備，但這個綁定沒有 SSL Check 位址，無法連線確認；與 SNI 有沒有被 Server Policy 使用無關，判斷不變。

### 決定（AUTH-WP-2e）

| 編號 | 決定 |
| --- | --- |
| E-1 設備名稱 | 綁定服務卡片第一列改為插頭圖示 → 設備名稱 → 狀態徽章；名稱列只寫服務與範圍。憑證與裝置卡不變。「從憑證看」「從裝置看」與全部檢視都相同 |
| E-2 SNI 使用狀況 | SNI 卡片多一行：目標上次「從設備讀取」（WP-2b `target_inventory`）的結果與讀取時間。有使用：`Server Policy：policy_161, policy_162 · 12/21 09:19 讀取`；沒有使用：`沒有被任何 Server Policy 使用 · … 讀取`（警告色，文字與目標頁的表格相同）。不另外連設備；沒讀過或讀取結果裡沒有這個範圍時不顯示；Server Policy 與管理介面卡片不加（設備沒有對應資訊）。拓撲 API 的三個端點在每個綁定多帶 `usage`（`used_by`、`read_at`，沒有資料為 null） |
| E-3 範圍短寫法 | 拓撲卡片的名稱列改為 `服務: 第一個範圍值, 其他欄位: 值`，例如 `Server Policy: policy_162`、`SNI: SNI_172.16.0.161, 網域: .*`；沒有範圍的服務只寫服務名稱。推送紀錄、綁定表格等其他地方維持完整寫法 |

【判讀】
- `usage` 的查詢只查已經通過讀取範圍過濾（組織與 Site）的目標，並且只採用組織與目標相同的讀取資料；資料庫的複合外鍵本來就不允許不同組織，程式再檢查一次（縱深防禦）。存的讀取資料若無法通過 `InventoryRecord` 驗證就略過，不讓整個拓撲圖失敗。
- 範圍比對用整個範圍物件相等（服務相同、每個欄位相同），所以同一個 SNI 設定的不同網域分開判斷。
- 讀取時間在卡片上用 `月/日 時:分`（當地時間），完整時間在目標頁。

內容：後端 `api/topology_schemas.py`（`TopologyUsage`、`TopologyBinding.usage`）、`api/routes/topology.py`（`_usages()`，三個端點都帶）；前端 `api/topology.ts`（型別）、`components/topology/TopologyNodeCard.vue`（第一列設備名稱、SNI 使用列）、`useTopologyText.ts`（`deviceName()`、`usage()`、`serviceUsage()`、`shortTime()`；名稱列改用短寫法）、`composables/usePushLabels.ts`（`shortScopedText()`、`scopedShort()`）；i18n `topology.node.usedBy`、`unused`、`readAt`；DS `TopologyCanvas.md`。

測試：後端 `tests/test_topology_usage.py`（新增：有使用、沒有使用、讀取結果沒有這個範圍、沒讀過、Server Policy 與管理介面、三個端點、讀取不寫稽核、存的資料無法驗證時略過、跨組織讀不到、Site 管理員只看到自己的、資料庫拒絕不同組織的讀取資料）；前端 `useTopologyText.spec.ts`（新增）、`usePushLabels.spec.ts`（短寫法）。卡片外觀由手動檢查。

結果：WP-2e 已合併 PR #85（2026-12-21 15:07，main `0f8fa18`）；crx-dev 實測 7 項通過、手動檢查 6 項通過（2026-12-21 15:59）。

## M5 WP-2f：拓撲圖的縮放、關聯清單的篩選、SSL Check 補確認（2026-12-21）

範圍：專案負責人 2026-12-21 15:59 的回饋（「全部」符合畫面縮到 49% 看不清，希望能自己預設比例；關聯清單的名稱點了會離開拓撲圖；FWB-7611 SNI 做了 SSL Check 仍顯示「已寫入，未能確認」）與 16:08 的修訂（比例可輸入；點名稱篩選、操作欄進明細）。16:10 在卡片選「照修訂後的計畫做」核准（AUTH-WP-2f，外部檔案 `WP-2f-Plan.md`）。分支 `feat/m5-wp2f-topology-zoom-filter`，從 main `0f8fa18` 開。

### 決定（AUTH-WP-2f）

| 編號 | 決定 |
| --- | --- |
| K-1 縮放 | 控制列的百分比改成可輸入（Enter 或離開欄位時套用）；新增「開啟時」選單：符合畫面（預設）、75%、100%，存成個人偏好 `topology_zoom`（`fit`／`75`／`100`，個人偏好依 M1e 不寫稽核）。75%／100% 時打開、切換檢視、重新排列與放大檢視都用這個比例，從畫面左上角開始；「符合畫面」按鈕照舊 |
| K-2 關聯清單 | 點憑證、裝置名稱 = 在拓撲圖篩選（切到對應的檢視、留在本頁、回到上方，新增一筆瀏覽紀錄，上一頁可回來）；新增「操作」欄，「憑證明細」「裝置明細」進明細頁。是 DataTable「名稱欄連到明細頁」的例外，只用在拓撲圖清單（`DataTable.md` 註明） |
| K-3 SSL Check 補確認 | 服務的徽章是最近一次推送的結果。那次結果是「已寫入，未能確認」（當時沒有 SSL Check 位址），而之後（檢查時間不早於推送完成時間）的 SSL Check 為「一致」（裝置提供目前版本）時，拓撲圖與關聯清單改顯示綠色「已由 SSL Check 確認」，裝置卡也跟著算正常。推送紀錄本身不改；其他推送結果不受影響 |

【判讀】
- 輸入的比例範圍用畫板本身的縮放限制 20～200%（計畫寫 25～200%）：縮小按鈕本來就能到 20%，範圍一致，輸入欄才不會出現「目前值超出範圍」。
- 「無法確認」（`unconfirmed`，寫入狀態不明）不適用 K-3：寫入本身沒有確定，SSL Check 一致也可能是推送之前就在的版本。

內容：後端 `api/schemas.py`（`TopologyZoom`、`UserPreferences.topology_zoom` 與更新欄位）；前端 `api/auth.ts`（型別）、`stores/preferences.ts`（`topologyZoom`、`setTopologyZoom()`）、`composables/topology.ts`（`confirmedByCheck()`、`serviceLevel()`、`openingViewport()`、`clampPercent()`、`TOPOLOGY_ZOOMS`）、`components/topology/useTopologyOpening.ts`（新增）、`TopologyControls.vue`（可輸入的百分比、「開啟時」選單）、`TopologyAutoLayout.vue`、`TopologyCanvas.vue`、`useTopologyText.ts`（徽章文字）、`views/topology/TopologyView.vue`（名稱篩選、操作欄）；i18n `topology.opening.*`、`topology.node.confirmedByCheck`、`topology.list.certificateDetail*`、`targetDetail*`；DS `TopologyCanvas.md`、`DataTable.md`。

測試：後端 `tests/test_me_preferences.py`（`topology_zoom` 預設、存取、不合法的值 422、存的值壞掉回到預設）；前端 `composables/topology.spec.ts`（開啟時的視窗位置、比例範圍、SSL Check 補確認的四種情況）。縮放、清單與徽章的畫面由手動檢查。

結果：WP-2f 已合併 PR #86（2026-12-21 16:33，main `e58d21f`）；crx-dev 實測 7 項通過、手動檢查 6 項通過（2026-12-21 17:30）。

## M5 WP-2g：拓撲圖的預設比例、預設大畫板、卡片的兩種操作（2026-12-21）

範圍：專案負責人 2026-12-21 17:30 的回饋：75%／100% 打開時靠左，不好用，希望記住上次的比例或有一個「把目前比例設成預設」的按鈕；拓撲圖預設就要是大畫板，左側選單不縮小，關聯清單預設收合；憑證與裝置卡片點了可以在拓撲圖篩選，或選擇「在拓撲圖查看」「明細頁」。17:34 在卡片選「照計畫做」核准（AUTH-WP-2g，外部檔案 `WP-2g-Plan.md`；採按鈕，不採自動記住上次比例）。分支 `feat/m5-wp2g-topology-layout`，從 main `e58d21f` 開。

### 決定（AUTH-WP-2g）

| 編號 | 決定 |
| --- | --- |
| G-1 預設比例 | 「開啟時」選單改為「預設：符合畫面／N%」下拉按鈕，選單「設為目前比例（N%）」「改回符合畫面」。個人偏好 `topology_zoom` 改為 `fit` 或 20～200 的整數，WP-2f 存的 `"75"`、`"100"` 讀成 75、100（依 M1e 不寫稽核）。固定比例打開時圖置中；某個方向比畫板大時從上緣或左緣開始。不自動記住上次的比例：每次縮放都會寫入帳號設定，臨時放大後下次打開也是放大 |
| G-2 預設大畫板 | 頁面標題列、提示列與畫板卡片預設佔滿頂欄以下的視窗，左側選單不縮小；「放大檢視」保留，再縮小選單、隱藏頁面標題。關聯清單預設收合、展開後捲到清單、狀態不存；列印時一律展開 |
| G-3 卡片的兩種操作 | 憑證與裝置卡片的名稱點了跳出選單「在拓撲圖查看」「明細頁」（已經是目前畫的對象時不顯示「在拓撲圖查看」）；綁定服務卡片維持連到推送紀錄 |

【判讀】
- 「設為目前比例」只存設定、不移動畫面（畫面已經是這個比例）；「改回符合畫面」存設定並馬上符合畫面。
- 大畫板的最小高度：整個區塊 520px、畫板卡片 360px，矮視窗時改為捲動頁面，不壓扁畫板。

內容：後端 `api/schemas.py`（`TopologyZoomPercent`、`TopologyZoom`）；前端 `api/auth.ts`（型別）、`composables/topology.ts`（`Box`、`openingViewport()` 置中、拿掉 `TOPOLOGY_ZOOMS`）、`components/topology/useTopologyOpening.ts`（量畫出的大小與畫板尺寸）、`TopologyControls.vue`（預設比例下拉按鈕）、`TopologyNodeCard.vue`（名稱選單）、`views/topology/TopologyView.vue`（大畫板版面、清單收合、列印展開）；i18n `topology.defaultZoom.*`（取代 `topology.opening.*`）、`topology.node.viewHere`、`details`、`topology.list.titleCount`、`expand`、`collapse`；DS `TopologyCanvas.md`。

測試：後端 `tests/test_me_preferences.py`（百分比存取與上下限、19／201／小數／文字回 422、WP-2f 存的 `"75"`／`"100"` 照樣讀出、壞值回到 `fit`）；前端 `composables/topology.spec.ts`（置中、比畫板大時從上緣與左緣開始、上限）。版面、清單收合與卡片選單由手動檢查。

結果：WP-2g 已合併 PR #87（2026-12-21 17:58，main `2286233`）；crx-dev 實測 7 項通過，手動檢查完成（2026-12-21 18:12），提出兩項意見，由 WP-2h 處理。

## M5 WP-2h：拓撲圖留出關聯清單標題、預設比例選單（2026-12-22）

範圍：專案負責人 2026-12-21 18:12 對 WP-2g 的意見：拓撲圖太高，希望畫面最下面看得到「關聯清單」，其餘空間給拓撲圖；「符合畫面」已有按鈕，選單的「改回符合畫面」改成回到預設比例。2026-12-22 00:14 在卡片選「保留為第三項」核准（AUTH-WP-2h，外部檔案 `WP-2h-Plan.md`）；00:20 提出三項名稱，00:22 第三項選「重設比例」，並要求第二項也顯示存好的比例。分支 `feat/m5-wp2h-topology-fit-list`，從 main `2286233` 開。

### 決定（AUTH-WP-2h）

| 編號 | 決定 |
| --- | --- |
| H-1 清單標題露在畫面底部 | 收合的關聯清單標題列也放進「一個視窗高度」的版面，畫板取剩下的高度（最少 360px）。展開清單時畫板維持展開前的高度，清單往下接、頁面變長並捲到清單；「放大檢視」時清單照舊隱藏 |
| H-2 預設比例選單 | 「將比例設為預設值（N%）」（目前比例存成預設）、「回自定預設比例（M%）」（畫面回到存好的預設並置中，不改設定；預設是符合畫面時顯示「（符合畫面）」）、「重設比例」（預設改回符合畫面，只在預設是百分比時出現）。平常只有兩項 |

【判讀】
- 畫面已在存好的百分比時，「將比例設為預設值」與「回自定預設比例」都灰掉（沒有作用）；預設是符合畫面時「回自定預設比例」一律可按（與「符合畫面」按鈕效果相同）。
- 「重設比例」存設定並馬上符合畫面（沿用 WP-2g「改回符合畫面」的行為）。
- 展開清單時畫板的高度取展開前實際的高度；之後改變視窗大小，畫板不跟著變，收合後恢復。

內容：前端 `composables/topology.ts`（`defaultZoomMenu()`、`DefaultZoomAction`）、`TopologyControls.vue`（選單三項）、`views/topology/TopologyView.vue`（清單移進一個視窗高度的區塊、展開時固定畫板高度）；i18n `topology.defaultZoom.setCurrent`、`backToDefault`、`reset`（取代 `backToFit`）；DS `TopologyCanvas.md`。後端不改。

測試：前端 `composables/topology.spec.ts`（預設是符合畫面時兩項、百分比時三項、已在預設比例時灰掉）。版面與選單動作由手動檢查。

結果：WP-2h 已合併 PR #88（2026-12-22 00:43，main `7f159fc`）；手動檢查 5 項通過（2026-12-22 00:53），crx-dev 實測 6 項通過（2026-12-22 00:57）。

## M5 WP-3：FortiGate SSL VPN、防火牆認證與 VDOM（2026-12-22）

範圍：M5 開工計畫的 WP-3（M5-Q09～Q12）。FortiGate Connector 加兩個業務服務 `sslvpn`、`auth`，兩者都可以指定 VDOM。專案負責人 2026-12-22 01:08 在卡片選「照計畫做」核准（AUTH-WP-3，外部檔案 `WP-3-Plan.md`，W3-a～W3-k 照建議，SSL Check 位址維持選填）。分支 `feat/m5-wp3-fortigate-vdom`，從 main `7f159fc` 開。

### 決定（AUTH-WP-3）

| 編號 | 決定 |
| --- | --- |
| W3-a（M5-Q09）服務與範圍 | `sslvpn`（`config vpn ssl settings` 的 `servercert`）、`auth`（`config user setting` 的 `auth-cert`，防火牆認證與 Captive Portal）。範圍只有 `vdom`（選填，空白等同 `root`）；建立後不能改（W1-c） |
| W3-b（M5-Q10）匯入位置 | 指定 `root` 以外的 VDOM 時，每個呼叫加 `?vdom=`，憑證以 `scope=vdom` 匯入該 VDOM；`root` 照 M4 以 `scope=global` 匯入 |
| W3-c（M5-Q07）同名物件 | 照 W2-e：同名物件有 CertRoboX 標記、而且指紋相同就沿用；其他同名物件拒絕，不覆蓋 |
| W3-d（M5-Q11）SSL Check 位址 | 維持選填（與 FortiWeb 的 Server Policy、SNI 相同；留空＝不確認，結果「已寫入，未能確認」）；綁定表單加 SSL VPN 埠與認證 1003 埠的提示。不採原 M5-Q11「必填」的建議 |
| W3-e 從設備移除 | 可以：綁回出廠的 `Fortinet_Factory`，確認不再出示這張憑證，再清理 |
| W3-f 沒有 SSL VPN 的機型 | 不能在設備上寫入（見下方判讀） |
| W3-g VDOM 下拉清單 | 實作選用方法 `inventory()`：`cmdb/system/vdom` 與各 VDOM 目前的 `servercert`、`auth-cert`；讀不到時可手動輸入 |
| W3-h 清理的保護 | 只刪有標記、不在保留清單、不是目前綁定的物件；FortiOS 拒絕刪除使用中的物件時跳過 |
| W3-i Token 權限 | 一個目標一個 Token，要能改全域與各 VDOM 的設定；說明檔列出需要的權限，實機確認後記錄最小權限 |
| W3-j（M5-Q12）多 VDOM 的實驗室 | 專案負責人 2026-12-22 01:09：FG-VM 不能開多 VDOM，會另加一台可設定 VDOM 的實體 FortiGate。在那之前 VDOM 只用模擬設備測，列為未實機驗證 |
| W3-k FortiWeb ADOM | 2026-12-22 01:08 決定（卡片「先標註，WP-3 之後再加」）：WP-3 不做，記為已知限制（`docs/connectors/fortiweb.md`）；WP-3 之後另開 WP，`server_policy`、`sni` 加選填範圍 `adom`，做法沿用 VDOM，管理介面憑證仍是全域，需要開了 ADOM 的實驗室 FortiWeb |

【判讀】
- W3-f：`services()` 不詢問設備，一律列出三種服務。沒有 SSL VPN 的機型在推送的 `read_binding` 就收到 404，工作以 `device_unsupported` 失敗、設備不變。這樣管理介面推送的請求與 M4 錄下的完全相同（`tests/test_fortigate_replay.py` 不需重新錄製）；計畫原本寫「讀不到就不列 `sslvpn`」，效果相同（寫入前就停）。
- W3-h：`sslvpn`、`auth` 的清理另外保留同一個 VDOM 的 SSL VPN 與防火牆認證目前用的物件；`management` 的清理維持 M4 的請求順序，仍靠 FortiOS 拒絕刪除使用中的物件。
- 範圍存成 `{"vdom": "root"}`：留空的 VDOM 在驗證時補成 `root`，所以「留空」與「填 root」是同一個綁定。VDOM 名稱只接受 1～31 字的英數字與 `._-`，不符合時在任何請求之前就以 `device_rejected` 停下。
- `auth` 推送前沒有設定憑證時，回滾與「從設備移除」把 `auth-cert` 設回空字串（未實機驗證）；`sslvpn` 推送前沒有憑證時不能回滾（`device_unsupported`）。
- `upload` 遇到同名物件時下載它的憑證比對指紋；匯入 CA、PKCS#12、標記都帶同一個 VDOM。
- 實機測試另開 `tests/test_fortigate_services_lab.py`（`root` VDOM，直接呼叫 Connector），不改 `tests/test_fortigate_lab.py`，M4 的步驟與錄製流程不變。
- 目標頁的設備清單卡片依目標種類顯示：FortiGate 是「設備上的 VDOM 與憑證」（一張表，欄位設定 `target_inventory_vdoms`），FortiWeb 維持 Server Policy 與 SNI 兩張表。

內容：後端 `app/connectors/fortigate.py`（服務、`VdomScope`、`?vdom=`、VDOM 匯入、同名沿用、`inventory()`、清理保護、`Fortinet_Factory`）；`tests/fortigate_fake.py`（多 VDOM、SSL VPN、認證設定、沒有 SSL VPN 的 VDOM、每個服務與 VDOM 各一個 TLS 埠）；前端 `BindingDialog.vue`（SSL Check 提示依服務）、`TargetInventoryCard.vue`（VDOM 表）、`composables/targets.ts`（`vdomRows()`）；i18n 服務名稱「SSL VPN」「防火牆認證」、欄位 `vdom`；`docs/connectors/fortigate.md`、`fortiweb.md`（ADOM）。不改：Connector 介面、資料表、工作協定。

測試：`tests/test_fortigate_services.py`（範圍驗證、`root` 與其他 VDOM 的請求、沒有 SSL VPN、VDOM 匯入、同一張憑證綁三種服務只匯入一次、綁定時連線中斷、回滾含 `auth` 設回空、清理保護、`inventory()`、agent 的成功／已回滾／回滾失敗／連不到、移除回 `Fortinet_Factory`、錯誤不含 Token）；`tests/test_fortigate_connector.py` 與重播測試照樣通過；前端 `composables/targets.spec.ts`（`vdomRows()`）。實機：`tests/test_fortigate_services_lab.py` 待在 FG-VM 執行；多 VDOM 待實體 FortiGate。

結果：WP-3 已合併 PR #89（2026-12-22 01:35，main `668cf0f`）；crx-dev 實測 8 項通過（2026-12-23 15:49）。手動檢查時 FG-VM 的 SSL VPN 推送成功，防火牆認證推送寫入成功（設備上已是新憑證），但 SSL Check 位址 `10.16.0.252:1003` 連不到，結果「無法確認」，等推送後確認的重試約 3.5 分鐘，期間同一台設備不能跑別的工作，由 WP-3b 處理。

## M5 WP-3b：沒有 SSL Check 位址時讀回設備設定、執行中的文字（2026-12-23）

範圍：專案負責人 2026-12-23 15:55～15:57 的意見：防火牆認證的頁面要跳出認證畫面才看得到，SSL Check 確認不到；工作明細執行中顯示「等待執行」會誤導；等 SSL Check 不應該讓設備長時間不能跑別的工作。16:00 在卡片選「沒填位址時讀回設定」核准（AUTH-WP-3b，外部檔案 `WP-3b-Plan.md`，B-1～B-4）；B-5 在 16:22 的 commit 同意卡片選「同意，含只再試 1 次」。分支 `feat/m5-wp3b-auth-confirm`，從 main `668cf0f` 開。

### 決定（AUTH-WP-3b）

| 編號 | 決定 |
| --- | --- |
| B-1 執行中的文字 | 工作執行中時工作明細顯示「執行中（工作明細會在結束後列出）」；排隊中維持「等待執行」 |
| B-2 讀回設備設定 | 綁定沒有 SSL Check 位址時，agent 在綁定、commit 之後用既有的 `read_binding` 讀回設定（步驟 `verify_binding`）：指向剛上傳的物件、設備有回報指紋時也等於新憑證，才算確認。結果仍是 `written_unconfirmed`，代碼 `binding_verified`，畫面顯示「已寫入，設備設定已確認」。有 SSL Check 位址的推送（包括所有管理介面推送）不變，請求順序不變，M4 錄下的重播測試不用重錄 |
| B-3 讀回不符 | 不回滾（綁定呼叫已成功），結果「已寫入，未能確認」，警告 `binding_not_new`，這一步標為失敗；讀不到時同樣不回滾 |
| B-4 提示與文件 | 防火牆認證的 SSL Check 提示改為建議留空；`docs/connectors/fortigate.md` 同步 |
| B-5 推送前就連不到時縮短確認 | 推送前的 SSL Check 連不到時，推送後只在第一段等待（5 秒）後再試 1 次，不跑完整的重試（原本約 3.5 分鐘）；推送前連得到時照舊重試 |

【判讀】
- `binding_verified` 放在結果的 `code` 欄位（原本只放失敗原因）：不新增結果種類，資料表與工作協定都不用改；推送紀錄的「原因」欄會顯示「沒有 SSL Check 位址，已讀回設備的設定確認」。
- 「已寫入，設備設定已確認」的徽章用綠色（與 WP-2f「已由 SSL Check 確認」相同）；它確認的是設備的設定，不是用戶端實際看到的憑證，文件已註明。
- 推送紀錄、工作明細、通知鈴、拓撲圖卡片共用 `usePushLabels().result()` 與 `jobLevel()`。

內容：後端 `app/agent/runner.py`（`_binding_written`、`BINDING_VERIFIED`、`BINDING_NOT_NEW`、推送前連不到時的確認計畫）；前端 `composables/pushJobs.ts`（`confirmedBySetting`、`outcomeKey`）、`usePushLabels.ts`（`result`）、`PushJobDetailView.vue`、`PushJobsTable.vue`、`NotificationBell.vue`、`useTopologyText.ts`；i18n；`docs/connectors/fortigate.md`。不改：Connector 介面、資料表、回滾邏輯。

測試：`tests/test_agent_runner.py`（讀回確認、讀回不符、讀不到、推送前連不到只再試一次、推送前連得到照舊重試）；`tests/test_fortigate_services.py`（防火牆認證沒有位址時由設定確認）；前端 `composables/pushJobs.spec.ts`。

結果：WP-3b 已合併 PR #90（2026-12-23 16:31，main `62c15d5`）；crx-dev 實測 7 項通過（2026-12-23 16:52）。手動檢查 1～4、7 項通過；第 5、6 項發現多個綁定時的清理問題（舊憑證一直留著、移除 SSL VPN 時刪掉防火牆認證保留的上一版、工作明細看不出刪了什麼），由 WP-3c 處理。

## M5 WP-3c：同一台設備多個綁定時的清理（2026-12-23）

範圍：專案負責人 2026-12-23 16:52 回報 WP-3b 手動檢查的三項發現（FG-VM）：
1. 防火牆認證從 `wp5-aia-…` 換成 `crx-renewal-certs-…` 後，舊的 `wp5-aia-…` 一直留在設備上。
2. 刪除 SSL VPN 綁定並「從設備移除」：`crx-renewal-certs-…` 仍被防火牆認證使用，所以沒刪（正確，W3-h），但工作明細只寫「清理舊憑證 完成」，看不出刪了什麼、留了什麼。
3. 同一次移除的清理把 `wp5-aia-…`（防火牆認證綁定的上一版）刪掉了。

原因：延後清理（M4-Q09）只排給最近一次推送是成功的綁定，沒有 SSL Check 位址的推送（「已寫入，…」）從來不排（發現 1）；清理與移除只把「這個綁定」的物件放進保留清單，Connector 刪的是有標記、不在保留清單、沒被使用的所有物件，同一台設備有多個綁定時就刪到別的綁定保留的上一版（發現 3；M4 只有管理介面一個服務，所以沒遇到）。16:56 在卡片選「照計畫做」核准（AUTH-WP-3c，外部檔案 `WP-3c-Plan.md`，C-1～C-4）。分支 `feat/m5-wp3c-cleanup-keep`，從 main `62c15d5` 開。

### 決定（AUTH-WP-3c）

| 編號 | 決定 |
| --- | --- |
| C-1 整台設備的保留清單 | 清理與移除工作另外帶 `also_keep`：同一台設備其他綁定（最多 100 個）各自最近一次「計入清理」的推送（見 C-2），以及最近一次設備可能已在使用新物件的推送（成功、已寫入未確認、未確認、回滾失敗、失敗未回滾）的新物件與上一版。agent 把它和保留清單一起交給 `cleanup`；「服務是否還在用保留物件」的檢查仍只看這個綁定自己的。工作協定在 `CleanupPayload`、`RemovePayload` 各加選填欄位 `also_keep`（最多 400 筆），版本不變；Connector 介面不變 |
| C-2 讀回確認的推送也排延後清理 | 「已寫入，設備設定已確認」（`written_unconfirmed` + `binding_verified`，WP-3b）和成功一樣，`push_cleanup_days` 天後排延後清理，保留它的新物件與上一版。沒有讀回確認的「已寫入，未能確認」不排 |
| C-3 清理步驟寫出結果 | 工作明細的「清理舊憑證」步驟下列出刪除的物件名稱（取自結果的 `deleted`），沒有刪除時寫「沒有刪除任何物件」，並註明目前版本、上一版、其他綁定保留的物件與設備上仍在使用的物件都會保留 |
| C-4 舊物件保留天數 | 維持原設計：推送後 `push_cleanup_days`（預設 30 天，「系統設定」可改，最少 1 天）才清理，保留目前與上一版。不在推送成功後馬上刪：回滾與人工換回要用上一版 |

【判讀】
- C-1 除了計畫寫的「最近一次寫入成功」，也保留其他綁定最近一次「設備可能已在使用新物件」的推送（例如「已寫入，未能確認」）的物件：這種推送的上一版同樣可能要換回，多保留只是延後刪除，少保留會刪到別人要用的物件。
- 沒有出廠物件的移除（FortiWeb `server_policy`、`sni`）：這個綁定上傳過、但其他綁定也保留的物件（同名沿用）不算這個綁定的，不刪，也不因為別的綁定在使用而拒絕移除；只剩這種物件時結果為成功，代碼 `remove_kept_for_others`（「這張憑證還有同一台設備的其他綁定保留，沒有從設備刪除」）。
- FortiWeb `cleanup` 原本以「保留清單是空的」判斷是移除、允許 policy／SNI 已不在設備上；移除現在會帶其他綁定的物件，所以改為 policy／SNI 不在時一律視為沒有使用任何物件。延後清理在呼叫 `cleanup` 前已先讀回綁定，policy 不在時不會走到這裡。
- `also_keep` 是選填欄位，但工作協定拒絕不認得的欄位：之後 crx-agent 與中控台分開部署時，兩邊要一起更新到這一版。

內容：後端 `app/agent/protocol.py`（`also_keep`、`ALSO_KEEP_MAX`）、`app/agent/runner.py`（清理與移除交給 `cleanup` 的保留清單、`REMOVE_KEPT_FOR_OTHERS`）、`app/connectors/fortiweb.py`（policy／SNI 不在時的判斷）、`app/push/run.py`（`kept_push()`、`others_keep()`）、`app/push/sweep.py`（延後清理改用 `kept_push()`）；前端 `composables/pushJobs.ts`（`deletedObjects`）、`PushJobDetailView.vue`；i18n；`docs/connectors/fortigate.md`、`fortiweb.md`、README。不改：Connector 介面、資料表、回滾邏輯。

測試：`tests/test_push_cleanup_keep.py`（其他綁定的保留清單、只取同一台設備、延後清理不刪其他綁定的上一版、讀回確認的推送排延後清理而未確認的不排）；`tests/test_agent_cleanup.py`（`also_keep` 不刪、不算服務在用；舊訊息沒有這個欄位也接受、上限）；`tests/test_fortigate_services.py`（實機情境：移除 SSL VPN 不刪防火牆認證的目前版與上一版）；`tests/test_fortiweb_connector.py`（其他綁定保留的物件不刪、policy 不在時仍保留其他綁定的物件）；前端 `composables/pushJobs.spec.ts`。

結果：WP-3c 已合併 PR #91（2026-12-25 09:57，main `c80ec6c`）；crx-dev 實測 8 項通過（2026-12-25 10:40，pytest 108、vitest 462）。手動檢查 1～4 項通過（2026-12-25 10:41）：移除 SSL VPN 綁定的清理顯示「沒有刪除任何物件」；移除防火牆認證綁定（沒有 SSL Check 位址，「已寫入，未能確認」）的清理刪除 `crx-renewal-certs-20270110` 與 `wp5-aia-crx-dev-test-6e199-20270202`。第 5 項（隔天確認延後清理）為選做。

## M5 WP-2i：FortiWeb ADOM（2026-12-25）

範圍：W3-k（2026-12-22 01:08）決定 ADOM 在 WP-3 之後另開 WP。專案負責人 2026-12-25 10:49 在卡片選「FortiWeb ADOM 依文件先做」（手上沒有開了 ADOM 的 FortiWeb，先依文件與規格寫程式和模擬測試）；10:56 在卡片選「照計畫，加 ADOM 清單」核准（AUTH-WP-2i，外部檔案 `WP-2i-ADOM-Plan.md`，A-1～A-6，A-4 採 (b)）。編號放在 WP-2 系列：開工計畫的「WP-4 之後」（Palo Alto、FortiADC、模式 B）不受影響。取代 W2-d（ADOM 不支援、`vdom` 固定 `root`）。分支 `feat/m5-wp2i-fortiweb-adom`，從 main `c80ec6c` 開。

依據（文件，未實機驗證）：REST API 登入的 `vdom` 欄位就是 ADOM（Fortinet 社群技術文章）；`system/global` 的 `adom-admin`、`system/admin` 的 `domains`（7.6.0、8.0.0 設定 API 規格）；規格沒有列出 ADOM 清單的 API；CLI 參考與管理手冊把 X.509 憑證列為全域設定（不確定，待實機確認）。

### 決定（AUTH-WP-2i）

| 編號 | 決定 |
| --- | --- |
| A-1 範圍 | `server_policy`、`sni` 的範圍加選填 `adom`（英數開頭，英數、`.`、`_`、`-`，最長 31 字）。留空或 `root` 存成沒有這個鍵：既有綁定的 JSON 不變，不會有兩個綁定指向同一處。`management` 不加 |
| A-2 請求 | 有 `adom` 的綁定，所有請求用 `vdom: <ADOM>` 登入；沒有 `adom` 的請求不變。HA 檢查與 `management` 用 `root` |
| A-3 憑證放哪裡 | 用 ADOM 的登入上傳，設備放在哪裡就用哪裡；實機若證實不行，改成上傳用 `root`、綁定用 ADOM（只改 Connector 內部） |
| A-4 (b) ADOM 清單 | 目標參數 `adoms`（逗號分隔，最多 16 個，`root` 與重複的自動去掉，留空不存）。「從設備讀取」先讀 `root`，再逐一用各 ADOM 登入讀 Server Policy 與 SNI |
| A-5 清理與移除 | 照 WP-2b／WP-3c 的規則，在綁定的 ADOM 內進行 |
| A-6 驗證狀態 | 文件與 status 標「依文件實作、未實機驗證」；唯讀診斷腳本 `fwb-adom-diag.py`（外部檔案，只有 GET），有設備時先跑，再決定 A-3 |

【判讀】
- 「沒人使用才刪除」的移除工作，`inventory()` 除了目標參數的 ADOM，也讀這個綁定自己的 ADOM（範圍有 `adom` 時）：否則參數沒列這個 ADOM 時，看不到 ADOM 裡其他 policy／SNI 對憑證的使用，可能刪到還在用的物件。「從設備讀取」（沒有範圍）只讀參數列的 ADOM。
- 讀取設備的結果：選項的範圍帶 `adom`（可直接當綁定的範圍），憑證的使用者寫成 `<ADOM>: <名稱>`，各 ADOM 的憑證依名稱合併（第一個讀到的參照數為準）。參數裡的 ADOM 在設備上不存在時整次讀取失敗（`device_auth_failed`），不跳過，免得清單看起來完整但少了一個 ADOM。
- 計畫寫「設備清單卡片依 ADOM 分組」：做成 Server Policy 與 SNI 兩個表格各加一欄「ADOM」（沒有 ADOM 時寫 `root`），目標參數有 ADOM 清單時預設顯示，否則預設隱藏、可在「欄位」打開；列的順序就是讀取順序（`root` 在前，再依參數順序），所以同一 ADOM 的列排在一起。
- 範圍的欄位順序：`adom` 放在各範圍自己的欄位後面（表單先填 policy 再填 ADOM）。資料庫 JSONB 依鍵長排序會把 `adom` 排在 `policy` 前面，所以畫面的範圍文字（`scopeText`、拓撲圖的短寫法）把 `adom`、`vdom` 放到最後：「Server Policy: policy_162, ADOM: adom-a」；只有 VDOM 的範圍不變（「SSL VPN: root」）。
- 從設備清單選範圍時，表單從空白開始填入選項的值：原本是疊加在目前的值上，先選了有 ADOM（或 VDOM）的選項、再選 `root` 的選項，會留下前一個的 ADOM／VDOM。這個問題 FortiGate VDOM（WP-3）也有，一起修正。

內容：後端 `app/connectors/fortiweb.py`（`FortiWebParams`、`target_adoms()`、範圍的 `adom`、依綁定的 ADOM 登入、HA 檢查用 `root`、`inventory()` 逐一讀 ADOM）；`tests/fortiweb_fake.py`（多個 ADOM：登入的 `vdom` 決定看到哪個 ADOM 的 policy／SNI，不存在的 ADOM 回 401；憑證庫共用）；前端 `components/push/BindingDialog.vue`、`TargetInventoryCard.vue`（ADOM 欄）、`composables/targets.ts`（`pickedValues()`、`adomOf()`）、`usePushLabels.ts`（範圍文字的順序）；i18n 欄位 `adom`、`adoms`；`docs/connectors/fortiweb.md`（「ADOM」一節）、`status.md`、README。不改：Connector 介面、工作協定、資料表（範圍存在既有的 jsonb）、回滾邏輯。

測試：`tests/test_fortiweb_connector.py`（範圍與參數驗證、`root` 與空白相同；沒有 ADOM 的推送只用 `root` 登入；ADOM 綁定的每個請求用 ADOM 登入、只有 HA 檢查用 `root`；在 ADOM 裡的成功、回滾、回滾失敗、推送前連不到；不存在的 ADOM；ADOM 內的清理；ADOM 內的「沒人使用才刪除」，參數沒列 ADOM 也看得到 ADOM 裡的使用；讀取各 ADOM）；`tests/test_push_fortiweb.py`（API 端到端：參數正規化、`root` 範圍存成沒有鍵且與既有綁定衝突、ADOM 綁定推送、移除前的檢查與移除）；前端 `composables/targets.spec.ts`、`usePushLabels.spec.ts`。

結果：WP-2i 已合併 PR #92（2026-12-25 12:48，main `043b2dd`）；crx-dev 實測 8 項通過、手動檢查 5 項通過（2026-12-25 13:06，FortiWeb 沒有開 ADOM：沒有 ADOM 的推送照舊、欄位與清單）。ADOM 的實際行為待有開 ADOM 的 FortiWeb。

## M5 WP-2j：目標的 ADOM 清單照填的內容保存（2026-12-25）

範圍：專案負責人 2026-12-25 13:06 看完 WP-2i 手動檢查第 1 項提出：清單填 `root, root`，再打開編輯卻是空的，看不出之前設了什麼。14:01 同意改成照填的內容保存。屬 WP-2i 的後續修正；分支 `feat/m5-wp2j-fortiweb-adom-list`，從 main `043b2dd` 開。

| 項目 | 決定 |
| --- | --- |
| 目標參數 `adoms` | 照填的內容保存，只去掉重複與前後空白；`root` 留著。上限改寫為「`root` 以外最多 16 個」。留空仍不存 |
| 讀取 | 不變：先讀 `root`，再依清單順序讀其他 ADOM；清單裡的 `root` 不會讀第二次 |
| 綁定範圍的 `adom` | 不變：留空或 `root` 存成沒有這個鍵（A-1），否則同一條 policy 會有兩個綁定 |
| 從設備讀出 ADOM 清單 | 等有開 ADOM 的設備時，用 `fwb-adom-diag.py` 確認 `system/admin` 的 `domains`（CertRoboX 帳號能進的 ADOM）或 `system/interface` 的 `adom` 能不能用；之前維持手動填（14:01） |

【判讀】讀取清單卡片的 ADOM 欄，原本在參數有值時預設顯示；現在參數可能只有 `root`，改為「列了 `root` 以外的 ADOM」才預設顯示（`listsOtherAdoms()`）。

內容：`app/connectors/fortiweb.py`（`FortiWebParams`、`target_adoms()`）；前端 `TargetInventoryCard.vue`、`composables/targets.ts`；i18n 欄位說明；`docs/connectors/fortiweb.md`、README。不改：Connector 介面、工作協定、資料表、回滾邏輯。

測試：`tests/test_fortiweb_connector.py`（照填保存、只有 `root`、`root` 以外 16 個的上限、`root` 只讀一次）；`tests/test_push_fortiweb.py`（API 保存的參數）；前端 `composables/targets.spec.ts`。

## M5 WP-3d：FortiGate 多 VDOM 的實機準備（2026-12-25）

範圍：專案負責人 2026-12-25 14:01 要求「先寫 FortiGate VDOM，跟 FortiWeb ADOM 一樣，等有設備再回來測試」。VDOM 的功能 WP-3（PR #89）已依文件寫好並以模擬 FortiGate 測試，所以這次只補實體 FortiGate 到了以後能馬上驗證的東西，加上文件查到的兩個風險。14:08 在卡片選「照計畫做」核准（AUTH-WP-3d，外部檔案 `WP-3d-VDOM-Plan.md`，V-1～V-4）。分支 `feat/m5-wp3d-fortigate-vdom-lab`，從 main `043b2dd` 開；PR #93（WP-2j）合併後把 main 合併進來。

依據（文件，未實機驗證）：API 管理員的 VDOM 清單沒有某個 VDOM 時，帶 `?vdom=` 的請求回 HTTP 403（Fortinet 社群技術文章「API error 403 … in multi-VDOM environment」）；FortiOS 7.2.9、7.2.10 已知問題 830538（global 匯入的 local 憑證可能只出現在第一個 VDOM，7.2.11 修正）。

### 決定（AUTH-WP-3d）

| 編號 | 決定 |
| --- | --- |
| V-1 唯讀診斷 | `fgt-vdom-diag.py`（外部檔案，不在 repo，只有 GET，不印 Token；位址限實驗室網段，先顯示管理介面憑證指紋，確認後才送 Token）：`vdom-mode`、VDOM 清單、每個 VDOM 能否存取、SSL VPN 與認證的憑證、`root` 不帶參數與各 VDOM 的憑證清單（`range`、`source`）。實體 FortiGate 到了先跑 |
| V-2 實機測試加 VDOM | `tests/test_fortigate_services_lab.py` 讀環境變數 `CRX_LAB_VDOM`：有設定時同樣的步驟在那個 VDOM 跑，沒設定時照舊跑 `root`。名稱格式不對時直接失敗，不連設備 |
| V-3 403 的說明 | 不是 `root` 的 VDOM 回 403 時，錯誤說明加上「或 API 管理員沒有這個 VDOM」與 VDOM 名稱；`root` 的說明不變 |
| V-4 文件 | `docs/connectors/fortigate.md` 的權限一節補 API 管理員的 VDOM 清單設定、已知問題 830538、實驗室測試的 `CRX_LAB_VDOM` 與診斷腳本 |

【判讀】
- V-3 的 VDOM 名稱從請求路徑的 `?vdom=` 取出（`root` 不帶參數），錯誤碼仍是 `device_rejected`。說明只有方法、路徑與 VDOM 名稱，不含 FortiGate 的回應內容。
- 已知問題 830538 不影響目前的做法：`root` 以 `scope=global` 匯入、只在 `root` 使用；其他 VDOM 以 `scope=vdom` 匯入。FortiGate 的版本到了要記下來。

內容：後端 `app/connectors/fortigate.py`（403 的說明）；`tests/fortigate_fake.py`（`denied_vdoms`：API 管理員沒有的 VDOM 回 403）；`tests/test_fortigate_services_lab.py`（`CRX_LAB_VDOM`）；`docs/connectors/fortigate.md`、`status.md`。不改：Connector 介面、工作協定、資料表、回滾邏輯、`root` 的請求（M4 錄下的回應重播不變）。

測試：`tests/test_fortigate_services.py`（API 管理員沒有的 VDOM 回 403 時說明帶 VDOM 名稱、不含 Token；`root` 的說明不變）。實機測試只在專案負責人明確要求時執行。

結果：已合併 PR #94（2026-12-25 14:43，main `e873dbd`）；crx-dev 實測 7 項中 6 項通過（15:04），未通過的「名稱格式不對時直接停下」是檢查腳本的比對寫錯，pytest 確實在收集時停下，腳本已修正；FG-VM 的 SSL VPN 立即推送正常（15:08）。FG-VM 的唯讀診斷（15:16，FortiOS 7.2.14，`no-vdom`）：VDOM 清單只有 `root`，`root` 帶不帶 `?vdom=root` 的本機憑證清單相同（19 張，`range` 都是 `global`），SSL VPN 使用 CertRoboX 匯入的憑證。多 VDOM 仍待實體 FortiGate。

## M5 WP-2k：目標的 ADOM 清單預設 root（2026-12-25）

範圍：WP-2j 已合併 PR #93，crx-dev 實測 8 項、手動檢查 4 項通過（2026-12-25 15:04）。專案負責人同時提出：「要讀取的 ADOM」沒填時，預設直接填 `root` 是否合理。15:06 在卡片選「預設填 root」核准。屬 WP-2j 的後續修正；分支 `feat/m5-wp2k-fortiweb-adom-default`，從 main `e873dbd` 開。

| 項目 | 決定 |
| --- | --- |
| 目標參數 `adoms` | 預設 `root`；沒填或清空時存成 `root`（取代 WP-2j 的「留空仍不存」）。讀取的 ADOM 不變 |
| 既有的目標 | 不用 migration：資料庫沒有這個鍵時照舊讀 `root`；編輯時欄位顯示 `root`，儲存後才寫入 |
| 表單的預設值 | 表單先填好設備定義（JSON Schema）的 `default`，已有的值優先，機密欄位不套用。FortiGate 綁定的 `vdom` 預設本來就是 `root`，所以也會先填好；儲存的內容不變 |
| 綁定範圍的 `adom` | 不變：留空或 `root` 存成沒有這個鍵（A-1），否則同一條 policy 會有兩個綁定 |

內容：`app/connectors/fortiweb.py`（`FortiWebParams`）；前端 `composables/targets.ts`（`FormField.default`、`initialValues()`）；i18n 欄位說明；`docs/connectors/fortiweb.md`、`fortigate.md`、README。不改：Connector 介面、工作協定、資料表、回滾邏輯。

測試：`tests/test_fortiweb_connector.py`（沒填、空白都存成 `root`，格式帶預設值）；`tests/test_push_fortiweb.py`（API 清空後存成 `root`）；前端 `composables/targets.spec.ts`（先填預設值、已有的值優先、機密欄位不套用）。

結果：已合併 PR #95（2026-12-25 15:25，main `d90245d`）；crx-dev 實測 8 項通過、手動檢查 4 項通過（15:34）。

## M5 WP-4：FortiADC Connector（2026-12-25）

範圍：專案負責人 2026-12-25 15:35 選 FortiADC 為下一種設備（回答 M5-Q13）。15:42 在卡片選「照計畫，換群組成員」核准（AUTH-WP-4，外部檔案 `WP-4-Plan.md`，F-1～F-10）。原始設計 v5 寫「更新 Local Cert Group **或** Client SSL Profile」，本 WP 選前者。分支 `feat/m5-wp4-fortiadc`，從 main `d90245d` 開。

### 決定（AUTH-WP-4）

| 編號 | 決定 |
| --- | --- |
| F-1 帳密 | API Token：專用的 REST API 管理員、Global Admin = Yes、信任主機只填中控台。先比對釘選的指紋才送 Token |
| F-2 業務憑證的綁定對象 | Local Certificate Group 的一個成員（服務 `cert_group`，範圍 `group`＋`member`）。Client SSL Profile 與 Virtual Server 不動 |
| F-3 內建群組 | 標示不支援，請先建立自己的群組與 Profile |
| F-4 雙憑證、OCSP Stapling 的成員 | 不支援，回報原因、不改設備 |
| F-5 VDOM | 一開始就有選填的 `vdom`（預設 `root`），憑證匯入該 VDOM；未實機驗證 |
| F-6 從設備讀取 | 群組成員、目前的憑證、使用它的 Virtual Server |
| F-7 從設備移除 | `management` 換回出廠 `Factory`；群組成員只刪沒有任何地方使用的憑證 |
| F-8 HA | 連到次機就拒絕工作，不改設備 |
| F-9 辨認自己匯入的憑證 | 憑證物件的註解（`comments`）標記「Managed by CertRoboX」 |
| F-10 中繼 CA | 匯入中繼 CA、建自己的群組，與憑證在同一個請求一起換；鏈不完整只警告 |

### 寫程式前的實機探測

FortiWeb 當時合併後才發現匯入方式不對，補了三個修正 PR，所以這次先探測再寫。腳本是外部檔案，不在 repo，由專案負責人在兩台實驗室 FortiADC（7.6.8 build0711、8.0.4 build0136）執行，兩台結果相同：

| 步驟 | 結果 |
| --- | --- |
| 唯讀診斷（15:49） | Token 用標頭 `APITOKEN`（`Authorization: Bearer` 回 401）；管理介面憑證的欄位是 `https-server-cert`；憑證清單有序號、SHA-1、公鑰的 SHA-256，沒有 PEM 與參照數 |
| 寫入探測 1（15:52） | 憑證與加密的私鑰可以匯入、35 字的名稱可用、同名回 -15 不覆蓋、使用中刪除回 -23、可以寫註解、群組成員可以改也可以改回 |
| 寫入探測 2（16:00） | 中繼 CA 的上傳路徑是 `upload/certificate_intmed_ca`（沒有公開文件）；中繼 CA 沒有註解欄位；憑證與中繼 CA 群組可以在同一個請求換。換管理介面憑證的選做步驟沒有執行 |

**安全發現**：兩台的出廠管理憑證 `Factory` 完全相同（同一把私鑰）。只釘選它分不出是哪一台，拿到這把私鑰的人也能冒充設備收到 Token。正式環境要先換掉管理介面憑證再交出 Token；寫在 `docs/connectors/fortiadc.md`。

【判讀】
- 設備不回報憑證的 SHA-256：同名沿用時比對序號、SHA-1 與公鑰的 SHA-256 三者；`cert_group` 讀回的指紋留空，實際出示的憑證由 agent 的 TLS 確認判斷。
- 名稱上限 35 字：太長時截短憑證簡稱，保留 `-<yyyymmdd>`。中繼 CA 群組不能照 FortiWeb 用「憑證名稱＋`_chaincagrp`」（會超過長度），改用鏈內容的 SHA-256：`crx-<16 碼>_chaincagrp`，同一條鏈的憑證共用。
- 中繼 CA 沒有註解欄位，以名稱 `crx-ca-<SHA-256 前段>` 辨認；清理只在有刪除憑證時，順帶刪沒人使用的群組與中繼 CA。
- 換 `Factory` 後清理要信任出廠憑證：推送前就是 `Factory` 時用當時看到的指紋；否則只有設備經釘選的連線回報相同的出廠公鑰時，才信任已知的出廠指紋。
- 換管理介面憑證可能重啟 HTTPS，沿用 FortiWeb 的等待方式（10 秒後每 2 秒讀一次，連續兩次讀得到，最多再 90 秒）。
- HA 狀態只接受 `Standalone`、`Primary`、`Master`，沒看過的文字一律拒絕。
- 畫面上從設備移除的說明原本寫「Server Policy／SNI」，改成適用兩種設備的「綁定的服務位置」；稽核事件 `target_discover` 的名稱改為「從設備讀取可綁定的項目」。
- 修正既有問題：新增綁定時，選到沒有人使用的項目（FortiWeb 的 SNI 也是）會出現提醒，但手動填寫的範圍欄位跟著消失；改為兩者都顯示。

內容：後端 `app/connectors/fortiadc.py`（新）、`devices.py`（登記）；前端 `BindingDialog.vue`、`TargetInventoryCard.vue`、`composables/targets.ts`、`useTopologyText.ts`、中英文文字；`lab/inventory.example.yaml`；`docs/connectors/fortiadc.md`、`status.md`、README、`.claude/rules/connectors.md`。不改：Connector 介面、工作協定、資料表、權限與租戶過濾、回滾邏輯。

測試：`tests/test_fortiadc_connector.py`（以模擬 FortiADC `tests/fortiadc_fake.py` 測兩種服務的四種情境、HTTP 200 加負數視為失敗、指紋不符不送 Token、Token 與私鑰不出現在例外、次機拒絕、VDOM、清理只刪自己的）；`tests/test_push_fortiadc.py`（從建目標、讀取設備、推送到移除，含跨租戶讀不到）；`tests/test_fortiadc_lab.py`（實機，只在專案負責人明確要求時執行，**尚未執行**）；前端 `targets.spec.ts`、`useTopologyText.spec.ts`。

未實機驗證：換管理介面憑證、VDOM、HA 叢集、Virtual Server 指向 Client SSL Profile 的欄位。

結果：已合併 PR #96（2026-12-25 16:32，main `32f7ce9`）；crx-dev 實測 8 項通過（21:28）。手動檢查在新增綁定時提出意見，由 WP-4b 處理。

## M5 WP-4b：FortiADC 從 Virtual Server 選綁定位置（2026-12-25）

範圍：專案負責人 2026-12-25 21:28 手動檢查 WP-4 時提出，綁定不該要求知道憑證群組與成員編號，希望選 Virtual Server 就帶出設定；設備沒有自己的群組時希望能自動建立。21:37 在卡片選「自動建立群組」核准（AUTH-WP-4b，外部檔案 `WP-4b-Plan.md`，S-1～S-10），分兩個 PR：先做選 Virtual Server（本節），自動建立另做。21:40 補充：自動建立要可以選，關閉時設備上要先設定好 Client SSL Profile 與 Local Certificate Group。分支 `feat/m5-wp4b-fortiadc-virtual-server`，從 main `32f7ce9` 開。

### 決定（AUTH-WP-4b，第一階段）

| 編號 | 決定 |
| --- | --- |
| S-1 | 新增綁定時先選 Virtual Server，畫面帶出 Client SSL Profile、憑證群組、成員與使用中憑證。群組只有一張憑證時直接選好 |
| S-2 | 群組有多張憑證（SNI）時，再選要換哪一張，並標出預設的那一張 |
| S-3 | 群組名稱與成員編號平常不顯示；開啟「手動填寫」才顯示 |
| S-4 | 同一個群組也被其他 Virtual Server 使用時，列出名稱，提醒會一起換 |
| S-5 | 綁定存的仍是群組＋成員，避免共用群組的兩個 Virtual Server 各有一個綁定、搶同一個成員 |

第二階段（S-6～S-11）見下一章「M5 WP-4b 第二階段」。內建的 Client SSL Profile 不自動複製，畫面說明要先在設備上複製一份。

【判讀】
- `inventory()` 的選項 `details` 多兩個公開欄位：`profile`（使用這個群組的 Client SSL Profile）、`default`（群組的預設成員）。工作協定的格式不變（`details` 本來就是名稱與文字）。之前存下的讀取結果沒有這兩項，重新讀取後才有。
- 之後在設備上把 Virtual Server 換到別的群組時，綁定仍指向原本的群組，要重新建立綁定；有 SSL Check 位址時，推送會發現對外的不是新憑證。
- 換選另一個 Virtual Server、或關閉手動填寫時，先清掉之前帶出的群組與成員，避免看不到的欄位留著舊位置。
- FortiADC 沒有獨立的 SNI 設定：一個群組放多張憑證，依用戶端的主機名稱選用。沒有符合時用哪一張，文件沒寫，待實機確認。

內容：後端 `app/connectors/fortiadc.py`（`inventory()`）；前端 `VirtualServerPicker.vue`（新）、`BindingDialog.vue`、`TargetInventoryCard.vue`（「Client SSL Profile」欄與預設成員）、`composables/targets.ts`、中英文文字；`docs/connectors/fortiadc.md`、`status.md`、README。不改：Connector 介面、工作協定、資料表、推送與回滾。

測試：`tests/test_fortiadc_connector.py`（`profile`、`default`）；前端 `composables/targets.spec.ts`（依 Virtual Server 分組、共用群組、只有一張才自動選、不支援的原因）。

結果：已合併 PR #97（2026-12-25 23:32，main `b9ad649`）；crx-dev 實測 7 項通過（2026-12-26 01:50）。在 7.6.8 的新增綁定畫面選 Virtual Server，帶出的 Client SSL Profile、群組與成員正確。手動檢查提出三項畫面意見，由第二階段處理；第 7 項（SNI，選做）稍後再做。

## M5 WP-4b 第二階段：FortiADC 自動建立憑證群組與 Virtual Domain（2026-12-26）

範圍：同一份授權 AUTH-WP-4b。2026-12-25 21:40 專案負責人要求自動建立可以選，關閉時設備上要先設定好；21:51 要求把 Virtual Domain 納入設計；2026-12-26 01:50 對新增綁定提出三項畫面意見。分支 `feat/m5-wp4b2-fortiadc-auto-group`，從 main `b9ad649` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| S-6 | 自己建立的 Client SSL Profile 使用內建群組時，推送建立一個群組、放入新憑證，再讓 Profile 改用它。已有同名但不是我們建的就拒絕 |
| S-7 | 內建的 Client SSL Profile 不修改、不複製；畫面說明要先在設備上複製一份 |
| S-8 | 回滾：Profile 改回原本的內建群組，再刪掉建立的群組 |
| S-9 | 從設備移除時不把 Profile 改回內建群組，否則網站會變成出廠憑證；憑證仍在使用就不刪 |
| S-10 | 寫程式前先用探測腳本確認 |
| S-11 | 開關放在推送目標的設定（參數 `create_group`），預設關閉 |
| V-1 | 逐一讀每個 VDOM；選 Virtual Server 就帶入 VDOM |
| V-2 | `global` 的群組每個 VDOM 都看得到，但只能在 `global` 修改：標示並在推送前擋下 |
| V-3 | 自動建立只動 Profile 所在的 VDOM |
| V-4 | Profile 使用 `global` 的群組時不自動建立 |
| V-5 | Token 要用 Global Admin = Yes 的管理員（沿用 F-1） |
| V-6 | 不同 VDOM 可以有相同 IP：SSL Check 位址填連得到的那一個，連不到就留空 |

這些決定取代 AUTH-WP-4 的 F-2（只換成員）與 F-3（內建群組不支援）的一部分，只在開關打開時適用。

畫面意見（2026-12-26 01:50）：

| 意見 | 做法 |
| --- | --- |
| 「設備上的位置」不明顯，希望用階梯式的關聯圖 | 改成有外框的階梯圖，由 Virtual Server 往下到使用中憑證，一層一行 |
| 手動填寫的說明放在開關後面，用（）呈現 | 放在開關後面同一行 |
| Virtual Server 是必填，和「群組還沒有 Virtual Server 使用時手動填寫」矛盾 | 打開手動填寫時不顯示 Virtual Server，改填群組與成員 |

### 實機探測（2026-12-26）

`fadc-write-probe3.py`（外部檔案）由專案負責人在 7.6.8 與 8.0.4 執行，兩台都沒有開 VDOM，結果相同：

- `PUT load_balance_client_ssl_profile` 只送 `local_certificate_group` 就能改，也能改回；其他欄位不變。
- 新群組的第一個成員編號是 1；使用中的群組刪除時回 -23。
- 群組、成員與 Client SSL Profile 的建立與刪除都可以。

VDOM 的部分依文件實作，未實機驗證。

### 判讀

- 群組名稱是 `crx-<Profile 名稱>_certgrp`。計畫只寫 `crx-<Profile 名稱>`；加上結尾是為了和中繼群組 `crx-…_chaincagrp` 分開，並且能從名稱認出要建立的群組。
- 綁定的範圍仍是 `group`、`member`、`vdom`，存的是要建立的群組名稱。Connector 從名稱找回 Profile，所以不改資料表、Connector 介面與工作協定。
- 推送前讀到的內建群組記在 `DeviceBinding.details.replaced_group`，回滾用它改回。
- 群組建好、憑證放好以後才改 Profile，所以中途失敗時對外的憑證沒有變，建立的群組會刪掉。
- 上次中斷留下的同名群組，只有在沒有 Profile 使用，而且裡面全是有我們標記的憑證時，才刪除重建。
- 在設備上把 Profile 改用別的群組後，建立的群組仍留著並「使用」憑證，要先手動刪除群組，憑證才能從設備刪除。
- `create_group` 是 bool 參數，目標頁顯示「是／否」。

內容：後端 `app/connectors/fortiadc.py`（含**回滾**，請人工審閱）、模擬設備 `tests/fortiadc_fake.py`；前端 `VirtualServerPicker.vue`、`BindingDialog.vue`、`TargetInventoryCard.vue`、`TargetDetailView.vue`、`composables/targets.ts`、中英文文字；`docs/connectors/fortiadc.md`、`status.md`、README。

測試：`tests/test_fortiadc_create_group.py`（新：預設關閉、名稱、建立、回滾、設備上已被改過、中途失敗、中斷留下的群組、`global` 群組、VDOM）、`tests/test_push_fortiadc.py`（從設定開關到推送與稽核，其他組織回 404）、前端 `composables/targets.spec.ts`（要建立的群組、階梯圖的內容）。

結果：已合併 PR #98（2026-12-26 08:44，main `65d14f9`）。crx-dev 實測 8 項通過（2026-12-26 10:42）。手動檢查 7 項通過（2026-12-26 14:26，7.6.8）：SSL Check 故意填錯時回滾，Client SSL Profile 改回 `LOCAL_CERT_GROUP`、沒有留下建立的群組；填對時推送成功。檢查時對開關位置與刪除綁定提出的意見由 WP-4c 處理。

## M5 WP-4c：FortiADC 自動建立的開關移到綁定、刪除綁定時換回推送前的憑證（2026-12-26）

範圍：專案負責人 2026-12-26 11:04 對 PR #98 手動檢查提出兩項意見，11:12 核准計畫（「照計畫，兩項都做」）。分支 `feat/m5-wp4c-fortiadc-binding-switch`，從 main `65d14f9` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| T-1 | 開關「推送時自動建立憑證群組」放在新增綁定；選到的 Virtual Server 使用自己建立的 Client SSL Profile 與內建群組時才出現，預設關閉（修訂 S-11） |
| T-2 | 關閉時不能新增，畫面說明先在設備上設定好群組；打開後階梯圖顯示要建立的群組，不必重新讀取設備 |
| T-3 | 推送目標的 `create_group` 取消；存過的值不使用，也不顯示 |
| T-4 | 綁定的範圍名稱 `crx-<Profile 名稱>_certgrp` 就是同意，不多存欄位。內建的 Profile 與 `global` 的群組仍不能自動建立 |
| T-5 | 刪除綁定可勾選「也從設備移除」：先換回推送前的設定，再刪除新憑證。自動建立的群組則讓 Profile 改回內建群組，並刪除該群組（修訂 S-9，以及 FortiADC 的 W2b-b）。預設不勾，其他成員不動 |
| T-6 | 設備目前使用的必須是 CertRoboX 推送的憑證；被人換過時維持「沒人使用才刪除」 |
| T-7 | 推送前的憑證已不在設備上時，不改設備，回報失敗，綁定保留 |
| T-8 | 有 SSL Check 位址時，確認對外不再出示新憑證 |
| T-9 | 畫面提醒換回的憑證可能已經過期（平台不知道它的到期日） |
| T-10 | 只做 FortiADC 的憑證群組；FortiWeb 的 Server Policy 與 SNI 另外決定 |

### 判讀

- 資料表、Connector 介面與工作協定的格式都沒有變。`RemovePayload` 的 `default` 與 `objects` 同時有值，是新的組合：`default` 是推送前的設定，只有位置還在使用 `objects` 其中之一時才換回。以前中控台不會送出這種組合。
- 「推送前」取這個綁定最近一次「推送前不是 CertRoboX 憑證」的推送所記錄的設定。通常就是第一次推送；中間有人在設備上換過憑證時，會換回那一張，而不是更早的。
- 哪些服務會換回由設備定義的 `remove_restores` 登記，目前只有 `fortiadc` 的 `cert_group`。
- 自動建立的群組後來加了其他成員時（SNI），T-5 的「改回內建群組並刪除群組」會讓其他網域失去憑證，和「其他成員不動」衝突。做法：整個移除不執行、不改設備；刪除綁定的對話框也會先說明。
- 沒有 SSL Check 位址時，換回後讀回設備設定確認（同 WP-3b B-2），確認後刪除綁定。

內容：後端 `app/agent/runner.py` 的 `run_remove`、`app/push/run.py` 的 `setting_before`、`app/connectors/fortiadc.py`、`devices.py`、`base.py`、`app/api/routes/targets.py`（**移除與回滾**，請人工審閱）；前端 `VirtualServerPicker.vue`、`BindingDialog.vue`、`TargetInventoryCard.vue`、`TargetDetailView.vue`、`composables/targets.ts`、中英文文字；`docs/connectors/fortiadc.md`、`status.md`、README。

測試：`tests/test_fortiadc_connector.py`（換回成員、已被換過、舊憑證不存在、其他綁定仍使用、沒有 SSL Check 位址）、`tests/test_fortiadc_create_group.py`（改回內建群組並刪除、群組有其他成員、先前存的開關）、`tests/test_push_fortiadc.py`（從新增綁定到移除，續期後仍換回最初的設定，其他組織回 404）、前端 `composables/targets.spec.ts`。


結果：已合併 PR #99（2026-12-26 11:36，main `04a014a`）；crx-dev 實測 8 項通過、手動檢查 5 項通過（2026-12-26 12:47，7.6.8）。檢查時對中繼名稱與拓撲圖卡片提出的意見由 WP-4d 處理。

## M5 WP-4d：FortiADC 中繼依憑證命名、拓撲圖卡片（2026-12-26）

範圍：專案負責人 2026-12-26 12:47 提出名稱與拓撲圖的意見，14:26 指定卡片的排列，14:32 核准「只改中繼的兩種名稱」。分支 `feat/m5-wp4d-fortiadc-names`，從 main `04a014a` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| N-1 | 中繼 CA 群組 `<憑證名稱>_chaincagrp`，中繼 CA `<憑證名稱>_chainca`（多張時 `_chainca1`、`_chainca2`，從簽發這張憑證的開始） |
| N-2 | 名稱最長 35 字：憑證名稱 24 字以內照用；較長時年份改兩位數；仍放不下時截短簡稱並加 4 碼識別碼。群組與中繼 CA 用同一個開頭 |
| N-3 | 每張憑證有自己的中繼 CA 與群組，不再共用 |
| N-4 | 清理憑證時只刪以它命名、沒人使用的群組與中繼 CA |
| N-5 | WP-4d 之前建立的名稱不改（設備不能改名），綁定仍可使用，沒人使用時照舊清理 |
| N-6 | 只改 FortiADC。自動建立的憑證群組仍是 `crx-<Profile 名稱>_certgrp`，因為續期後憑證名稱會變，群組不能改名 |
| N-7 | 拓撲圖的憑證群組卡片：名稱列只寫群組，不寫成員編號 |
| N-8 | 名稱下方一行寫憑證名稱，同一個群組有多個綁定（SNI）時靠它分辨 |
| N-9 | VDOM 獨立一行，放在 Virtual Server 下方；root 也顯示 |
| N-10 | 目標頁、推送紀錄與稽核維持完整的寫法 |

### 判讀

- 名稱已被別的內容使用時（鏈換過，或有人手動建立），計畫寫「不覆蓋並拒絕」。實作改為不覆蓋、改用 WP-4d 之前依內容命名的格式，推送不會因為名稱而失敗。
- 中繼 CA 與群組沒有註解欄位，只能靠名稱辨認。以憑證命名的群組裡有其他中繼 CA 時，表示有人改過，不刪。
- 資料表、Connector 介面與工作協定的格式都沒有變。

內容：後端 `app/connectors/fortiadc.py`（`_drop_groups` 是**清理邏輯**，請人工審閱）；前端 `TopologyNodeCard.vue`、`useTopologyText.ts`、中英文文字；`docs/ui/components/TopologyCanvas.md`（卡片排列依 14:26 的指定）、`docs/connectors/fortiadc.md`、`status.md`、README。

測試：`tests/test_fortiadc_connector.py`（名稱長度與識別碼、每張憑證自己的鏈、名稱被使用時、清理新舊名稱）、前端 `useTopologyText.spec.ts`。

結果：已合併 PR #100（2026-12-26 14:55，main `4a98a3b`）；crx-dev 實測 8 項與 3 項手動檢查都通過（專案負責人 2026-12-26 15:08 回報）。

## M5 WP-4e：SSL Check 位址填錯時，推送前就擋下（2026-12-26）

範圍：專案負責人 2026-12-26 14:26 認為 SSL Check 填錯就讓整個推送失敗並不合理；14:36 選擇「推送前就擋下」，並提出先對照 Virtual Server 的 IP 與埠；14:58 選擇「IP 或埠不同時再比對憑證，也不符才擋」。分支 `feat/m5-wp4e-ssl-check-guard`，從 main `4a98a3b` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| K-1 | 推送前比對：SSL Check 位址出示的憑證，必須是這個服務在設備上目前使用的憑證，否則停下，不改設備 |
| K-2 | 結果是「失敗，設備未變更」，原因請使用者檢查位址；不自動重試 |
| K-3 | SNI 不誤擋：群組有多張憑證時，出示任何一張都算；FortiWeb 的 `sni` 服務不比對 |
| K-4 | 無法判斷時照原本的流程：推送前連不到、設備沒有回報目前的憑證 |
| K-5 | 比對通過、推送後不是新憑證時，維持自動回滾 |
| K-6 | 適用所有設備；FortiADC 先對照位址（K-10～K-12），憑證以公鑰比對 |
| K-7 | 推送紀錄步驟的 `mismatch` 等代碼改成中文 |
| K-8 | 新增綁定選了 Virtual Server 後，自動帶入它的 IP 與埠；已經自己填過的不覆蓋 |
| K-9 | 新增與編輯綁定時，填的 IP 或埠不屬於這個群組的 Virtual Server 就提醒，並列出設備上的位址；仍可儲存 |
| K-10 | 推送前 IP 與埠符合：照常推送 |
| K-11 | 不符，但出示的是這個群組的憑證（NAT、負載平衡）：照常推送並加註警告 |
| K-12 | 不符，出示別的憑證或連不到：停下，不改設備，並寫出設備上的位址 |

### 判讀

- 資料表、Connector 介面的方法與工作協定的格式都沒有變。位址與公鑰放在 `ScopeOption.details`，怎麼比對放在 `DeviceBinding.details` 的 `serves`；兩者都是公開資料。
- 管理介面的 SSL Check 就是目標自己的位址時不比對：agent 連的就是那裡，位址不會錯；設備可能只是還沒重新載入上一次的憑證。
- 設備目前用的已經是這張新憑證時不比對，讓上次沒有生效的推送可以重做。
- 設備的清單讀不到時不擋，加註 `confirm_not_compared`：推送後的確認與回滾還在。
- FortiWeb 7.6.11 不回報憑證內容，`server_policy` 無法事先比對，維持原本的流程。
- 多個 IP 的網域，要全部都是這個群組的位址才算符合，因為推送後的確認也要求全部換成新憑證。

內容：後端 `app/agent/address_guard.py`（新）、`app/agent/runner.py` 的 `_check_place`（**推送流程**，請人工審閱；回滾的條件不變）、`app/agent/confirm.py`、`app/connectors/base.py`、`fortiadc.py`、`fortiweb.py`、`app/certs/parse.py`；前端 `composables/sslCheckAddress.ts`（新）、`BindingDialog.vue`、`VirtualServerPicker.vue`、中英文文字；`docs/connectors/fortiadc.md`、`fortiweb.md`、`fortigate.md`、`status.md`、README。

測試：`tests/test_address_guard.py`（三種結果、多個埠與範圍、多個 IP、無法判斷、仍會回滾）、`tests/test_fortiadc_connector.py`（填到別的 Virtual Server、NAT、讀不到清單、回報的位址）、前端 `sslCheckAddress.spec.ts`。

同時記錄：專案負責人 2026-12-26 備妥開了 VDOM 的 FortiGate 與 FortiADC。FortiGate 起初只讀到 `root`，原因是 REST API 管理員沒有指派 `vd1`，指派後讀得到（15:01）。兩種設備在 VDOM 的推送都還沒有實機測試。

結果：已合併 PR #101（2026-12-26 15:24，main `a27ef74`）；crx-dev 實測 8 項通過（15:37）。手動檢查（15:56）：第 5 項（FortiWeb 7.6.11 管理介面、FG-VM 的 SSL VPN）通過。第 1 項沒有帶入位址：表單用的是 WP-4e 之前讀的清單，處理見「M5 WP-4f」。第 3、4 項在讀取設備時就停止（`certificate group not found`），原因是專案負責人已在 FADC-768 刪除那個憑證群組（16:04 確認），不是程式問題。第 1、3、4 項待重建群組後重測。

更正：專案負責人 15:57 說明 FortiADC-VM 沒有 VDOM 授權，16:14 回報 8.0.4 重新上傳授權後可以使用 VDOM。補上授權之前在 8.0.4 得到的結果不能代表有授權的設備，要重新探測；在那之前 FortiADC 的 VDOM 程式不修改，維持「未實機驗證」；看到的現象與之後的確認方式見 `docs/connectors/fortiadc.md`「VDOM」。FortiGate 的多 VDOM 用 FortiGate 40F（FortiOS 7.4.14）測試，讀取已確認。

## M5 WP-4f：新增綁定時自動重讀設備（2026-12-26）

範圍：PR #101 手動檢查第 1 項，新增綁定用了 3 小時前讀的清單，沒有帶入 SSL Check 位址，顯示的使用中憑證也是舊的。專案負責人 2026-12-26 16:06 核准 L-1～L-4；L-5（「找不到」的原因改成中文）不做，現在的英文說明清楚易讀。分支 `feat/m5-wp4f-binding-form-read`，從 main `a27ef74` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| L-1 | 開啟「新增綁定」時，上次讀取超過 10 分鐘（或沒有讀過）就自動讀一次設備；先顯示上次的清單，讀完再更新 |
| L-2 | 自動讀取失敗時保留上次的清單並寫出原因，仍可手動填寫 |
| L-3 | 已選的位置在新清單裡還在就保留，不在就清空；自己填的 SSL Check 位址不變 |
| L-4 | 適用 FortiADC、FortiWeb、FortiGate；編輯綁定不自動讀取 |

### 判讀

- 選到有範圍的服務才讀：管理介面沒有清單可選，不為它登入設備。每次開啟表單最多自動讀一次，失敗不重試。
- 沒有設定設備帳密時不自動讀。
- 選好的位置在新清單裡不見時顯示提醒。欄位仍是選擇時帶入的內容才清空，自己改過的保留。
- 讀完後，目標頁的設備清單卡片一起更新。
- 自動讀取用原本的「從設備讀取」API，所以同樣需要 `target.manage`，也寫 `target.discover` 稽核；沒有新增 API、資料表或權限。
- 一併修正 WP-4e 留下的問題：手動填寫切回選單後，Virtual Server 還顯示著，但沒有帶出群組與成員。

內容：前端 `composables/useDeviceInventory.ts`（新）、`BindingDialog.vue`、`TargetDetailView.vue`、中英文文字；`docs/connectors/fortiadc.md`、`fortigate.md`、`status.md`、README。

測試：`useDeviceInventory.spec.ts`（多久算舊、選好的位置還在不在、讀取失敗保留清單、同時只讀一次、較舊的結果不覆蓋較新的）。

結果：已合併 PR #102（2026-12-26 16:25，main `e0887d5`）；crx-dev 實測 5 項通過（16:34）。手動檢查 4 項，以及 PR #101 重測的第 1、3、4 項，專案負責人 16:48 回報完成。

重測時看到的情況（16:41，FADC-768）：SSL Check 位址不是這個 Virtual Server，但出示的也是出廠憑證 `Factory`，與群組當時使用的相同，所以依 K-11 加註警告後照常推送，推送後確認不符而回滾。出廠憑證每台都一樣，不能證明位址正確；是否改成擋下另案決定。

## M5 WP-4g：FortiADC VDOM 修正（2026-12-26）

範圍：8.0.4（10.16.0.164）補上 VDOM 授權後，兩次寫入探測（16:17、16:34）顯示 WP-4 依文件寫的 VDOM 做法有三個問題：管理介面憑證推不上去、全域群組的保護沒有作用、同一張憑證不能推到第二個 VDOM。專案負責人 2026-12-26 16:37 核准 G-1～G-7，G-3 採「重複才加 VDOM」。分支 `feat/m5-wp4g-fortiadc-vdom`，從 main `e0887d5` 開。

設備的行為見 `docs/connectors/fortiadc.md`「VDOM」。

### 決定

| 編號 | 決定 |
| --- | --- |
| G-1 | 全域的讀取、修改與刪除不帶 `?vdom=`，只有匯入帶 `vdom=global` |
| G-2 | 每個 VDOM 與全域各用自己的物件，不沿用全域的憑證；清理與移除只動綁定所在的地方 |
| G-3 | 名稱已被別的 VDOM 或全域使用時，憑證名稱加上 VDOM（`www-804-vd1-20270325`、`www-global-20270325`）；中繼與中繼群組跟著憑證名稱，超過 35 字時截短並加識別碼 |
| G-4 | 匯入前先讀每個 VDOM 的名稱；加上 VDOM 後仍重複就停下，設備不變更 |
| G-5 | Client SSL Profile 是全域物件時不提供自動建立群組，推送也在改設備之前擋下 |
| G-6 | 清理全域的舊憑證前，先確認沒有 VDOM 的群組使用它 |
| G-7 | 模擬 FortiADC 改成探測到的規則 |

### 判讀

- 設備上已經有同一張憑證（加了 VDOM 的名稱也算）時沿用，不因為短名稱空出來而再匯入一份。
- 自己的 VDOM 裡有同名但不是我們匯入的憑證時，照原本的做法拒絕，不改用加上 VDOM 的名稱。
- 依內容命名的中繼（WP-4d 的備用名稱）在開了 VDOM 時把 VDOM 算進識別碼，兩個 VDOM 才不會重名。沒開 VDOM 時名稱不變。
- 不放全域共用一份憑證：每個 VDOM 都會看得到，移除時也會互相牽動。

內容：`app/connectors/fortiadc.py`；測試 `fortiadc_fake.py`、`test_fortiadc_vdom.py`（新）、`test_fortiadc_connector.py`、`test_fortiadc_create_group.py`；`docs/connectors/fortiadc.md`、`status.md`、README。沒有改資料表、Connector 介面、工作協定與畫面。

結果：PR #103（2026-12-26 16:55 合併，main `f95a76f`）。crx-dev 實測 6 項通過（2026-12-26 17:41）。實機的手動檢查發現全域群組不能推送，由 WP-4i 處理，合併後用新的清單檢查。

## M5 WP-4h：SSL Check 位址自動填入管理位址、出廠憑證不能證明位址正確（2026-12-26）

範圍：專案負責人 2026-12-26 16:48 建議，管理介面的 SSL Check 位址應該用推送目標上已有的資訊自動填入；同時處理 WP-4e 重測時看到的情況（16:41 的推送，見上面 WP-4f）。16:50 核准 H-1～H-5（「兩項都做」）。分支 `feat/m5-wp4h-ssl-check-address`，從 main `f95a76f` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| H-1 | 新增綁定選管理介面時，SSL Check 位址直接填入推送目標的管理位址（主機、登錄 IP 與埠），可以修改；適用所有設備 |
| H-2 | 沒有修改就儲存時存成空值，也就是「使用目標的位址」，之後跟著推送目標的 IP 與埠 |
| H-3 | 編輯綁定時同樣顯示這個位址；換成其他服務時清掉自動填入的內容，自己填的保留 |
| H-4 | FortiADC 的位址不符，而出示的是出廠憑證 `Factory` 時，推送前就停下（`confirm_wrong_address`），設備不變更；修訂 K-11 |
| H-5 | 位址不符但出示群組自己的憑證（NAT、負載平衡）時，維持加註警告後推送 |

### 判讀

- 出廠憑證只影響「位址不符」時的判斷。位址相符，或設備沒有回報完整位址、只能比對憑證時，和以前一樣。
- 這次要推送的就是同一張憑證時不受影響：位址已經出示新憑證，照 WP-4e 的規則處理。
- 以前自己填了管理位址的綁定，內容與目標的位址完全相同時，下次編輯儲存後改存空值，檢查的位址不變。
- 代價：經過 NAT、群組又還在用 `Factory` 時，第一次推送會被擋下；先清空位址推送一次，換上自己的憑證後再填回。

內容：後端 `app/connectors/base.py`（`FACTORY_KEY_DETAIL`）、`fortiadc.py`、`app/agent/address_guard.py`；前端 `BindingDialog.vue`、`bindingCheck.ts`、文字；測試 `test_address_guard.py`、`test_fortiadc_connector.py`、`test_fortiadc_create_group.py`、`bindingCheck.spec.ts`；`docs/connectors/fortiadc.md`、`status.md`、README。沒有改資料表、API、Connector 介面與工作協定。

結果：PR #104（2026-12-26 17:15 合併，main `aa7be54`）。crx-dev 實測 8 項通過（2026-12-26 17:41）。手動檢查併入 WP-4i 的清單。

## M5 WP-4i：支援 FortiADC 的全域憑證群組（2026-12-26）

範圍：專案負責人 2026-12-26 17:11 指出，憑證、中繼 CA、中繼群組與憑證群組可以由所有 VDOM 共用，只有 Client SSL Profile 是每個 VDOM 各自獨立。設備上這兩種擁有方式都有（Fortinet 8.0.3 文件「Certificates and their domains」、16:34 的寫入探測），但 V-2 把全域群組擋下，集中在全域管理憑證的設備就完全不能推送。17:13 核准 J-1～J-7（「支援全域群組」），取代 V-2。分支 `feat/m5-wp4i-fortiadc-global-group`，從 main `aa7be54` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| J-1 | 全域群組可以綁定，範圍的 VDOM 記為 `global`；清單只列一次 |
| J-2 | 憑證與中繼匯入全域一次，在全域換群組成員；使用這個群組的所有 VDOM 同時換上 |
| J-3 | 新增綁定仍從 Virtual Server 選；使用全域群組時標示清楚，並列出會一起換憑證的 Virtual Server（名稱前面是 VDOM） |
| J-4 | SSL Check 位址可以是其中任何一個 Virtual Server；推送前的比對涵蓋所有 VDOM 的 Virtual Server |
| J-5 | 回滾、清理與從設備移除都在全域；還有 VDOM 或管理介面使用的憑證不刪除 |
| J-6 | VDOM 自己的群組維持 WP-4g 的做法 |
| J-7 | 自動建立群組不變：只在 Profile 使用內建群組時提供，建在 Profile 所在的 VDOM |
| J-8 | 推送目標頁的「設備上的憑證群組」一個群組一列：「範圍」欄標示全域或所屬的 VDOM，Client SSL Profile 與 Virtual Server 前面加上 VDOM，一行一個；全域群組排最上面，內建群組合併成一列排最後（17:49 在卡片選「一個群組一列」） |
| J-9 | 新增綁定選了 Virtual Server 就帶入它的 SSL Check 位址，不管憑證能不能更換、有沒有選好成員 |
| J-10 | 綁定的 VDOM 在設備上不存在時，推送前就停下並說明填的名稱 |

J-8～J-10 來自專案負責人 17:41 在 PR #104 合併後的實測。17:46 另外要求對照 8.0.4 的手冊：憑證與群組的歸屬規則和 8.0.3 相同。

### 判讀

- 綁定填了一般 VDOM、群組卻是全域的（手動填寫，或 WP-4g 之前建立的綁定）時不自動改，仍在改設備之前擋下，說明改用 `global`：範圍建立後不能修改，而且影響的 VDOM 變多，要由人重新建立綁定確認。
- 沒開 VDOM 的設備填 `global` 時擋下，不當成 `root`。
- 全域群組與管理介面使用同一張憑證時共用一份，因為兩者都在全域；各自的清理會保留對方使用中的憑證。
- 清單裡全域群組的 Client SSL Profile 名稱加上 VDOM；新增綁定的階梯圖只顯示所選 Virtual Server 那個 VDOM 的 Profile。
- 升級前讀取的清單仍記著「全域群組」不能更換：畫面改成請人重新讀取。
- 沒開 VDOM 的設備，「設備上的憑證群組」維持設備回報的順序，不顯示「範圍」欄。

內容：後端 `app/connectors/fortiadc.py`；前端 `VirtualServerPicker.vue`、`BindingDialog.vue`、`TargetInventoryCard.vue`、`targets.ts`、`sslCheckAddress.ts`、`useTopologyText.ts`、文字；測試 `fortiadc_fake.py`、`test_fortiadc_vdom.py`、`test_fortiadc_connector.py`、`test_fortiadc_create_group.py`、`targets.spec.ts`、`sslCheckAddress.spec.ts`、`useTopologyText.spec.ts`；`docs/connectors/fortiadc.md`、`status.md`、README。沒有改資料表、API、Connector 介面與工作協定。

結果：PR #105（2026-12-26 18:01 合併，main `826ef53`）。crx-dev 實測 10 項通過（2026-12-26 18:49）。手動檢查提出九點畫面意見後停止，由 WP-4j 處理。J-3 的「標示清楚」與 J-8 的編排由 WP-4j 取代。

## M5 WP-4j：FortiADC 畫面改以 Virtual Server 為主（2026-12-26）

範圍：專案負責人 2026-12-26 18:49 對 PR #105 的實測意見。設備換憑證的地方是憑證群組的成員，畫面也照這個角度寫；但管理的人要找的是「這個 Virtual Server 用哪張憑證」，內部用的 `global` 也直接出現在畫面上。P-7 的做法與 `docs/ui` 的 FortiADC 卡片寫法於 19:21 核准。分支 `feat/m5-wp4j-fortiadc-virtual-server`，從 main `826ef53` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| P-1 | 服務在畫面上的名稱從「憑證群組」改為「Virtual Server」；內部代碼 `cert_group` 不變，舊資料不受影響 |
| P-2 | 「設備上的憑證群組」改為「設備上的 Virtual Server」：一個 Virtual Server 一列，沒有被使用的群組不列出（取代 J-8） |
| P-3 | 欄位順序：Virtual Server、Client SSL Profile、VDOM、憑證群組、成員編號、憑證，最後是狀態 |
| P-4 | 綁定清單加上 Virtual Server、VDOM、憑證群組三欄 |
| P-5 | `VDOM: global` 不再出現在任何清單、推送紀錄與拓撲圖，改列出 Virtual Server；還沒讀過設備時只寫憑證群組名稱 |
| P-6 | 新增綁定拿掉「全域，所有 VDOM 共用」；會一起換憑證的 Virtual Server 仍在儲存前列出 |
| P-7 | 使用同一個憑證群組的 Virtual Server 共用一個綁定：新增綁定選到已經綁定的，就帶出那個綁定的憑證與 SSL Check 位址，儲存時修改它 |
| P-8 | 使用中的憑證是 CertRoboX 管理的，就自動選好，並顯示 CertRoboX 的名稱與版本 |
| P-9 | 舊格式的讀取結果提示重新讀取，不列出過時的內容 |

### 判讀

- P-7 沒有採用「每個 Virtual Server 各一個綁定」：設備上只有一張憑證，兩個綁定指定不同憑證時無法同時成立，還要改資料表、推送、回滾與移除。
- P-8 用設備回報的公鑰雜湊比對。續簽沿用同一把私鑰時，用設備上名稱的到期日分辨版本；仍分不出來就不寫版本。同一把公鑰對到多張憑證時不猜。
- 比對只查目標所屬組織、呼叫者有權限讀取，而且全組織共用或開放給這個 Site 的憑證；其他憑證不比對，也不透露它存在。
- 使用者自己選的憑證與自己填的 SSL Check 位址不會被自動帶入的內容蓋掉；例外是選到已經綁定的 Virtual Server，這時畫面顯示那個綁定的內容。
- 一個群組被多個 Client SSL Profile 使用時，舊的讀取結果分不出哪個 Virtual Server 用哪個 Profile。讀取結果多一個說明欄位 `server_profiles`，舊的結果照樣能顯示。
- 群組與成員編號仍可手動填寫，全域群組的 VDOM 仍要填 `global`：讀不到設備時需要。

內容：後端 `app/push/last_read.py`（新，使用狀況的查詢從 `routes/topology.py` 移來）、`routes/targets.py`、`routes/push.py`、`routes/topology.py` 與回應格式、`app/connectors/fortiadc.py`（只加讀取結果的說明欄位）；前端 `virtualServers.ts`（新）、`TargetInventoryCard.vue`、`TargetDetailView.vue`、`BindingDialog.vue`、`VirtualServerPicker.vue`、`usePushLabels.ts`、`useTopologyText.ts`、文字；`docs/ui/components/TopologyCanvas.md`（FortiADC 卡片）、`docs/connectors/fortiadc.md`、`status.md`、README。API 只在回應增加欄位（綁定與推送工作的 `usage`、讀取結果的 `certificates`）。沒有改資料表、Connector 介面、工作協定、推送與回滾流程。

結果：PR #106（2026-12-26 19:33 合併，main `2b22478`）。crx-dev 實測 11 項通過（2026-12-26 19:45）。手動檢查由專案負責人暫停，等 WP-4l 完成後重新列清單。P-4 的 Virtual Server 欄由 WP-4l 併入服務欄。

## M5 WP-4l：FortiADC 清單的 Virtual Server IP 與 SNI（2026-12-26）

範圍：專案負責人 2026-12-26 19:45 的要求。服務欄要和 FortiWeb 一樣，把 Virtual Server 的名稱寫在括號裡；另外新增 Virtual Server IP 與 SNI 是否啟用兩欄。SNI 欄的內容於 19:48 選定。WP-4k 保留給「同一個憑證群組加多張憑證（SNI）」。分支 `feat/m5-wp4l-fortiadc-server-columns`，從 main `2b22478` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| Q-1 | 綁定清單的服務寫成「Virtual Server（www-vs）」，每個 Virtual Server 一行，取代獨立的 Virtual Server 欄（修改 P-4）。推送紀錄、通知鈴與對話框同樣改用括號，並加上 VDOM：「Virtual Server（www-vs (root)、www-vs (vd1)）」 |
| Q-2 | 綁定清單新增「Virtual Server IP」欄，內容是 IP 與埠，和服務欄逐行對齊 |
| Q-3 | 綁定清單新增「SNI」欄：Client SSL Profile 的「Client SNI Required」是啟用或停用 |
| Q-4 | 「設備上的 Virtual Server」新增同樣兩欄，順序是 Virtual Server、Virtual Server IP、Client SSL Profile、SNI、VDOM、憑證群組、成員編號、憑證、狀態（修改 P-3） |
| Q-5 | 已存過欄位設定的帳號，新增的欄位放在欄位定義中前一欄的後面，不再接在最後。所有表格都適用；已存的順序、寬度與顯示設定不變 |

### 判讀

- Q-3 沒有採用「群組裡有沒有多張憑證」：那不是設備上的開關，而且「設備上的 Virtual Server」本來就會每張憑證一列。停用只代表不強制用戶端送出網域名稱，不代表設備不會依網域選憑證。
- Q-5 的原因：WP-4j 的欄位接在最後，被推到畫面右邊看不到，要捲動才會發現。
- 設備沒有回報、清單太長被截斷，或讀取結果是升級前的，都顯示「—」，不猜測。SNI 要重新讀取設備一次才會出現；IP 在原本的讀取結果就有。

內容：後端 `app/connectors/fortiadc.py`（讀取結果多一個說明欄位 `client_sni`）、`app/push/last_read.py`、`target_schemas.py`、`routes/targets.py`；前端 `TargetDetailView.vue`、`TargetInventoryCard.vue`、`virtualServers.ts`、`targets.ts`、`usePushLabels.ts`、`table-columns/layout.ts`、文字；測試含實際掛載推送目標頁的 `TargetDetailView.spec.ts`（新）；`docs/connectors/fortiadc.md`、`status.md`、README。API 只在 `usage` 增加 `addresses` 與 `client_sni`。沒有改資料表、Connector 介面、工作協定、推送與回滾流程。

結果：PR #107（2026-12-26 20:08 合併，main `97dedaa`）。crx-dev 實測 9 項通過（2026-12-26 20:25）。手動檢查由專案負責人暫停，等 WP-4m 完成後重新列清單。Q-1 與 Q-2 的「一個綁定一列、每個 Virtual Server 一行」由 WP-4m 改為一個 Virtual Server 一列。

## M5 WP-4m：FortiADC 綁定一個 Virtual Server 一列，各自 SSL Check（2026-12-26）

範圍：專案負責人 2026-12-26 20:25 的意見。綁定清單要以 Virtual Server 劃分，並加上 SSL Profile 欄，用括號區分 Client 與 Server。「每個 Virtual Server 各自 SSL Check」於 23:33 選定（R-1～R-4 一起核准），S-7 於 23:36 選定（S-1～S-8 一起核准）。分支 `feat/m5-wp4m-fortiadc-server-rows`，從 main `97dedaa` 開。

### 決定

| 編號 | 決定 |
| --- | --- |
| R-1 | 綁定清單一個 Virtual Server 一列，推送目標頁與憑證明細頁都是；群組有多張憑證（SNI）時每張一列（修改 Q-1） |
| R-2 | 新增「SSL Profile」欄，寫成「名稱（Client）」；「設備上的 Virtual Server」的「Client SSL Profile」欄改成同樣的名稱與寫法（修改 P-3、Q-4） |
| R-3 | 每個 Virtual Server 有自己的 SSL Check 位址與狀態（S-1～S-8） |
| R-4 | 每列都有推送、SSL Check、編輯、刪除；推送與刪除的對話框列出會一起受影響的 Virtual Server |
| S-1 | 一個綁定存多個 SSL Check 位址，每個 Virtual Server 一個。新資料表 `binding_check`（migration `0023`），原有的位址移到 IP 與埠相符的 Virtual Server |
| S-2 | 新增與編輯綁定時，共用這張憑證的每個 Virtual Server 各有一欄位址，自動帶入 IP 與埠；清空的不檢查 |
| S-3 | 每列的「SSL Check」只檢查那一個 Virtual Server，狀態與偵測到的憑證各自記錄 |
| S-4 | 推送前每個位址都要對到自己的 Virtual Server，任何一個填錯就停下，不改設備，並寫出是哪一個 |
| S-5 | 推送後同時檢查每個位址 |
| S-6 | 推送前就連不到的 Virtual Server 不觸發回滾，結果標示哪一個沒有確認到 |
| S-7 | 推送後至少一個確認換成新憑證，就保留新憑證，並標示沒有換成功的；全部都沒有換成功才回滾 |
| S-8 | 推送紀錄列出每個 Virtual Server 的結果；從設備移除時也逐一確認新憑證不再出現 |

### 判讀

- S-7 沒有採用建議的「有一個失敗就全部回滾」：一個 Virtual Server 有問題時，不擋住其他的更新。代價是沒有換成功的網站可能持續中斷，所以另立結果 `partly_confirmed`（部分成功），不算成功：推送紀錄用警告色並寫出名稱，通知鈴也會列出，目標不鎖定。
- 部分成功時設備上用的已經是新憑證，所以更新綁定的目前版本，排延後清理時也保留這次的物件。
- 回滾一定影響全部，無法只換回其中一個。回滾後，推送前連得到的每個 Virtual Server 都要換回原本的憑證，才算已回滾。
- S-4 比 WP-4e 嚴格：填到同一個群組的另一個 Virtual Server 也停下。兩個出示同一張憑證，光看憑證分不出來，狀態會記到錯的那一個。
- 位址只能設定給上次讀取設備時列出的 Virtual Server；讀不到設備而手動填寫群組時，仍用原本的單一位址 `confirm`。兩種不能同時使用。
- 推送紀錄、通知與拓撲圖仍是一個綁定一筆，因為推送本來就是一次換全部。拓撲圖的 SSL Check 狀態取最差的一個。
- 工作協定只新增選填欄位（`confirms`、`servers`）與一個結果值，舊訊息照樣能解析；其他設備維持單一位址，判斷不變。
- DNS over TLS / HTTPS 與 Real Server SSL Profile 的憑證這次只納入清單的設計，不實作：前者不屬於任何 Virtual Server，會自成一列；後者用「（Server）」標示。

內容：後端 `app/agent/protocol.py`、`decision.py`、`address_guard.py`、`runner.py`、`app/push/run.py`、`check_address.py`、`binding_check.py`、`last_read.py`、`app/models/target.py`、`alembic/versions/0023_binding_check.py`（新）、`routes/targets.py`、`routes/notifications.py`、`target_schemas.py`、`app/connectors/devices.py`（設備定義 `checks_per_server`）、`fortiadc.py`（只登記服務）、`app/egress/client.py`；前端 `bindingRows.ts`、`serverAddresses.ts`（新）、`useBindingCheck.ts`、`TargetDetailView.vue`、`CertificateBindingsCard.vue`、`BindingDialog.vue`、`PushDialog.vue`、`TargetInventoryCard.vue`、`PushJobDetailView.vue`、文字；測試 `test_agent_servers.py`、`test_push_servers.py`（新）與前端掛載測試；`docs/ui/components/TopologyCanvas.md`（部分成功的顏色）、`docs/connectors/fortiadc.md`、`status.md`、README。沒有改 Connector 介面。

結果：PR #108（2026-12-27 00:25 合併，main `5effdfb`）。crx-dev 實測 11 項通過（2026-12-29 12:13），原有的 3 個 SSL Check 位址都已歸到 Virtual Server。FADC-804（8.0.4，兩個 VDOM 共用全域憑證群組）的手動檢查完成（專案負責人 2026-12-29 13:01 回報），並提出下一節的意見；FADC-768 的第 9、10 項待執行。

## M5 WP-4m2：FortiADC 綁定表單以一個 Virtual Server 為主

範圍：專案負責人 2026-12-29 13:01 的手動檢查意見。分支 `feat/m5-wp4m2-read-failure-reason`，從 main `5effdfb` 開。「同一個憑證群組加多張憑證（SNI）」是另一個 PR（WP-4k）。

- M-1 「修改綁定」也顯示「設備上的位置」樹狀圖，內容來自上次讀取設備。讀取結果沒有這個位置時只顯示名稱。
- M-2 表單只顯示一個 Virtual Server 的樹狀圖與 SSL Check 位址：新增時是選到的，修改時是按「編輯」的那一列。
- M-3 共用同一張憑證的其他 Virtual Server 只列出名稱，按「顯示 SSL Check 位址」才展開。設備換一次憑證會一起換，所以儲存前一定看得到名稱。收起的位址照常儲存；和設備不同時自動展開。
- M-4 位址填錯而停止推送時，步驟寫出填的位址與設備上的位址。步驟的 `detail` 由「Virtual Server · 設備位址」改為「Virtual Server · 填的位址 ≠ 設備位址」，之前的紀錄照原樣顯示。
- M-5 從設備讀取失敗時，畫面寫「設備不接受這張憑證」，但讀取沒有送憑證。`device_rejected` 的文字改為「設備拒絕了這個要求」，並顯示 Connector 寫的原因（被拒絕的是哪一個請求；不含設備回應原文與機密）。API 在有原因時回 502 `{code, reason}`，稽核記在 `device_reason`。

內容：後端 `app/agent/runner.py`（讀取失敗的原因、位址填錯的步驟文字；推送與回滾的判斷不變）、`app/push/inventory.py`、`routes/targets.py`；前端 `DevicePlace.vue`（新，從 `VirtualServerPicker.vue` 移出樹狀圖）、`BindingDialog.vue`、`TargetDetailView.vue`、`PushJobDetailView.vue`、`serverAddresses.ts`、`usePushLabels.ts`、`useInventoryReadError.ts`、文字；`docs/connectors/fortiadc.md`、`status.md`。沒有改資料表、Connector 介面與工作協定。

結果：PR #109（2026-12-29 13:35 合併，main `89dfa4c`）。crx-dev 實測 9 項、手動檢查 5 項通過（2026-12-29 18:12）。

## M5 WP-4k：在 FortiADC 的憑證群組加一張憑證（SNI）

範圍：專案負責人 2026-12-29 13:01 的意見（新增與修改綁定沒有 SNI 的開關，一個憑證群組放不了兩張不同的憑證）。計畫 13:11 核准（K-1～K-9）。分支 `feat/m5-wp4k-fortiadc-sni`，從 main `89dfa4c` 開。依據是 2026-12-29 在 FortiADC 8.0.4 的寫入探測，設備的行為見 `docs/connectors/fortiadc.md`「SNI」。

| 編號 | 決定 |
| --- | --- |
| K-1 | 新增綁定選好 Virtual Server 後，出現開關「加一張其他網域的憑證（SNI）」，預設關閉。關閉：更換使用中的憑證。開啟：在群組加一個成員 |
| K-2 | 開啟後，樹狀圖的成員寫「成員 2（推送時新增）」，並列出群組裡現有的憑證 |
| K-3 | 推送時指定編號新增成員，不改原本的成員，也不改預設憑證。編號在推送前已經被別人用掉時停下，不覆蓋 |
| K-4 | 設備回 -154（群組沒有預設憑證）時重新讀取群組，確認成員存在才算成功 |
| K-5 | SSL Check 位址必須有新憑證的網域。表單自動帶入憑證的第一個網域；只有萬用字元網域時由使用者填寫 |
| K-6 | 群組裡已有另一張憑證涵蓋這個網域時，推送前就停下並說明 |
| K-7 | 回滾，或刪除綁定並從設備移除時，只刪除 CertRoboX 新增的成員，其他成員不動 |
| K-8 | 綁定清單每張憑證一列，標示哪一張是預設 |
| K-9 | 修改綁定可以換這個成員的憑證，不能把「加一張」改成「更換」；要改請刪除再新增 |

實作時的判讀：

- `binding.adds_entry`（migration `0024`，可為空）記的是範圍裡哪一個欄位是編號，例如 `member`；空值是更換現有的。沒有存成布林，因為 agent 與 Connector 需要知道是哪一個欄位，而且之後別的設備也能用。降版時若還有這種綁定就拒絕，否則移除時會去換回一張從來不存在的憑證。
- 工作協定只加選填欄位：`TargetSpec.adds_entry` 與 `PushPayload.entry_objects`（這個綁定推送過的物件名稱，最多 100 個）。沒有這些欄位的訊息照舊。Connector 介面的方法沒有增減，`TargetInfo` 多一個選填欄位 `adds_entry`。
- 「編號被別人用掉」檢查兩次：agent 比對成員使用的物件是不是這個綁定推送過的；Connector 在寫入前確認那張憑證有 CertRoboX 的標記。
- 第一次推送前成員還不存在，所以「推送前的設定」是空的，回滾就是刪除成員。之後的推送回滾到前一張。
- K-6 以推送前的 TLS 連線判斷，所以連不到或沒有填位址時不檢查。
- 設備的位置要在上次讀取的清單裡才能加（422 `binding_entry_list_unknown`），手動填寫的位置不提供開關。
- 綁定清單的 SSL Check 狀態：檢查的位址和設備上的 Virtual Server 位址不同時，寫出檢查的是哪一個位址（2026-12-29 13:17 的意見）。

內容：後端 `app/agent/`（`protocol.py`、`runner.py`、`confirm.py`、`address_guard.py`）、`app/connectors/`（`base.py`、`devices.py`、`fortiadc.py`）、`app/checker/hostname.py`、`app/push/`（`run.py`、`last_read.py`）、`app/api/`、`app/models/target.py`、migration `0024`；前端 `addedMember.ts`（新）、綁定表單、推送與刪除對話框、綁定清單、文字；文件。推送、回滾與移除都有改到，PR 標示需要人工審閱。

限制：7.6.8 還沒有探測依網域選憑證的行為。

結果：PR #110（2026-12-29 14:16 合併，main `1cc0d61`）。crx-dev 實測 9 項、手動檢查 8 項通過（2026-12-29 18:12，FADC-804，8.0.4），新增成員、推送與移除在這台實機確認。檢查後提出三點意見：拓撲圖由 WP-4q 處理；每個 Virtual Server 自己的憑證群組、憑證放在全域或 VDOM 由 WP-4p 處理（2026-12-30 00:27 核准）。

## M5 WP-4q：拓撲圖一個 Virtual Server 一張卡片，綁定清單縮窄

範圍：專案負責人 2026-12-29 18:12 的意見（拓撲圖 FortiADC 一個 Virtual Server 一張卡片，SNI 要有標示），2026-12-30 00:27 與 WP-4p 的計畫一起核准（T-1～T-3，含 `docs/ui/components/TopologyCanvas.md` 的修改）。00:28 補充：綁定清單每欄盡可能短，服務與 SSL Profile 分兩列。分支 `feat/m5-wp4q-topology-servers`，從 main `1cc0d61` 開。

| 編號 | 決定 |
| --- | --- |
| T-1 | FortiADC 一個 Virtual Server 一張卡片。共用一個綁定的各有一張；有多張憑證（SNI）的是同一張卡片，連到每張憑證 |
| T-2 | 卡片列出每張憑證，各有推送結果與 SSL Check 狀態，標示預設憑證；卡片的顏色取最差的一個 |
| T-3 | 群組有兩張以上的憑證時標示「SNI」；Client SSL Profile 的「Client SNI Required」啟用時另外標示「需要 SNI」 |
| T-4 | 綁定清單的服務分兩列（`Virtual Server`、`(名稱)`），SSL Profile 分兩列（`Client SSL`、名稱），預設欄寬縮短 |

判讀：

- 群組有幾張憑證由上次讀取設備判斷，沒有綁定的憑證也算，所以只看一張憑證的拓撲圖時也標示得出來。`usage` 多一個欄位 `certificates`。
- 卡片用這個 Virtual Server 自己的 SSL Check。一次推送有一個 Virtual Server 沒確認到（「部分成功」）時，之後檢查一致的那張卡片先變綠色，不必等另一個。
- T-4 也用在憑證明細頁、「設備上的 Virtual Server」與拓撲圖的關聯清單。憑證明細頁與關聯清單沒有 VDOM 欄，第二列寫 `名稱 (VDOM)`。
- 「連不到」的原因原本接在徽章裡，欄位窄時會被切掉，改寫在徽章下面一行。
- 之後的 Real Server SSL Profile 第一列寫「Server SSL」（取代 WP-4m R-2 的「（Client）」「（Server）」）。
- 自己調過的欄寬照舊保留；在表頭右緣按兩下會回到新的預設寬度。

內容：前端 `topology.ts`、`useTopologyText.ts`、`TopologyNodeCard.vue`、`TopologyView.vue`、`bindingRows.ts`、`usePushLabels.ts`、`useBindingCheck.ts`、`TargetDetailView.vue`、`CertificateBindingsCard.vue`、`TargetInventoryCard.vue`、文字；後端 `app/push/last_read.py`、`target_schemas.py`、`routes/targets.py`（只加 `certificates`）；`docs/ui/components/TopologyCanvas.md`、`docs/connectors/fortiadc.md`、`status.md`、README。沒有改推送、回滾、資料表、Connector 介面與工作協定。

結果：PR #111（2026-12-30 00:51 合併，main `135e462`）。crx-dev 實測 8 項通過（2026-12-30 01:13）。手動檢查時對標示與顏色提出意見，由 WP-4q2 處理；其餘項目併入 WP-4r 的手動檢查清單。

## M5 WP-4p：每個 Virtual Server 自己的憑證群組，憑證位置可選

範圍：專案負責人 2026-12-29 18:12 修正之前的兩點認知：VDOM 也可以有自己的憑證，不是只有 Global；一個 Virtual Server 用自己的憑證群組比較好，因為共用時牽動太多，尤其多 VDOM 又用 SNI。計畫 2026-12-30 00:27 核准（「獨立群組，憑證位置可選」）。分支 `feat/m5-wp4p-fortiadc-own-group`，從 main `135e462` 開。

| 編號 | 決定 |
| --- | --- |
| O-1 | 新增綁定時，Virtual Server 使用共用、全域或內建的群組，就出現開關「為這個 Virtual Server 建立自己的憑證群組」，預設開啟。關閉時照原本的做法：共用群組一起換，內建群組不能綁定（取代 WP-4c T-1「只有內建群組才出現，預設關閉」） |
| O-2 | 開關下面寫明推送會建立哪個群組、改哪一個 Client SSL Profile；樹狀圖顯示建立後的樣子 |
| O-3 | 原本的群組有多張憑證（SNI）時，新群組帶著同樣的成員、編號與預設憑證，只換選到的那一張 |
| O-4 | 同一個 VDOM 裡有別的 Virtual Server 使用同一個 Client SSL Profile 時不建立，列出是哪一個，請先在設備上複製 Profile。不自動複製 Profile，也不改 Virtual Server |
| O-5 | 回滾與從設備移除：Profile 改回推送前的群組（共用的也一樣），再刪除建立的群組 |
| O-6 | 群組建在 Virtual Server 所在的 VDOM，名稱加上 VDOM。已建立的群組不改名 |
| O-7 | 「憑證放在」：這個 VDOM（預設）或 Global（所有 VDOM 共用）。沒有開 VDOM 時不顯示；沿用全域的共用群組時固定是 Global |
| O-8 | 放在 VDOM 的憑證名稱一律在日期前加上 VDOM（取代 WP-4g G-3「重複才加」）；放在 Global 的不加，重複時才加 `global`。設備上已有的物件不改名 |
| O-9 | 憑證位置建立後不能改，要改請刪除綁定再新增 |

預設放在 VDOM 的理由：VDOM 通常用來分開不同單位，放在 Global 的憑證連同私鑰每個 VDOM 都能使用。

修訂先前的決定：WP-4j P-7（共用綁定）仍適用於沿用共用群組的情況，但不再是唯一的做法；WP-4c T-1 由 O-1 取代；WP-4g G-3 由 O-8 取代；WP-4b V-4（使用 `global` 群組的 Profile 不建立群組）由 O-1、O-3 取代，當時擔心的「其他網域失去憑證」由帶著原本的成員解決。

設備的行為（寫入探測 7，2026-12-30 00:28，8.0.4，`804-vd1`，只用測試物件，結束時全部刪除）：

- VDOM 的 Client SSL Profile 可以使用全域群組、改用 VDOM 自己的群組，再改回去。
- VDOM 的群組可以同時放 VDOM 與全域的憑證，搭配全域的中繼群組。
- 建立群組時可以一次放多個成員、指定編號，預設的那一個放最後。
- 使用中的群組不能刪除（-23）。

判讀：

- 開關只在有差別時出現：群組已經是這個 Virtual Server 自己的，就不顯示。新增綁定時自動重讀設備後才發現可以建立的，也預設開啟。
- 綁定的範圍寫著要建立的群組名稱，就是同意（沿用 WP-4c T-4）。有人在設備上把 Profile 改到別的群組，而建立的群組沒人使用時，下次推送會重新建立並改用它。
- 對外已經是同一張憑證、但群組還沒建立時，推送照樣執行，不會因為憑證相同就提早結束。
- 帶過來的憑證不會自動更新，表單寫明要各自新增綁定。
- 加一張憑證（SNI）可以同時建立群組，但取代內建群組時不行，先推送第一張再加。
- 移除時，建立的群組裡有推送前的群組沒有的憑證，就不移除（`group_shared`）；移除的正是加進去的那一張時，只刪除那個成員。
- 移除後 SSL Check 看到同一張憑證，而換回的群組現在用的就是它時，算正確。
- 建立或刪除群組後，crx-agent 重新讀取設備，中控台存下結果，畫面不必再按一次「從設備讀取」。
- 原本的共用綁定不自動轉換。Virtual Server 離開共用群組後，共用綁定不再檢查它（`confirm_server_gone`）。
- WP-4p 之前存的群組名稱（不含 VDOM）仍可推送，新增綁定只提供新的名稱。

資料：migration `0025` `binding.shared_store`（預設 false，現有的綁定不變）。工作協定的 `TargetSpec` 與 `TargetInfo` 多一個選填欄位 `shared_store`，設備定義多 `shared_places`；沒有增減 Connector 的方法。API 新增錯誤代碼 `binding_shared_store_unsupported`。

限制：從共用群組分出 Virtual Server 的完整推送、回滾與移除只用模擬設備測過，還沒有實機驗證；7.6.8 沒有探測過指定多個成員的編號。

結果：PR #112（2026-12-30 01:38 合併，main `776ce57`）。crx-dev 實測 10 項通過（2026-12-30 16:04）。手動檢查第 3 項沒有測到（FADC-804 的舊設定已清除）；第 4 項憑證放在 Global 的推送已寫入設備，但結果是「無法確認」：SSL Check 位址只有 IP，推送前後都連不到，可能是 Client SNI Required 開著（待重測確認）。其餘項目由 WP-4r 的手動檢查清單取代。

## M5 WP-4q2：拓撲圖的顏色把 SSL Check 算進去，標示改名

範圍：WP-4q 手動檢查時的意見。標示名稱由專案負責人 2026-12-30 01:17 指定；顏色 01:17 在決策卡片選「算進去」，兩項都包含 `docs/ui/components/TopologyCanvas.md` 的修改。分支 `feat/m5-wp4q2-topology-check-level`，從 main `776ce57` 開。

| 編號 | 決定 |
| --- | --- |
| U-1 | 憑證群組有兩張以上的憑證時標示「Multi-Cert」（取代 WP-4q T-3 的「SNI」） |
| U-2 | Client SSL Profile 強制用戶端送出網域名稱（「Client SNI Required」啟用）時標示「SNI」（取代 T-3 的「需要 SNI」），與綁定清單的 SNI 欄同一個意思 |
| U-3 | 服務卡片的顏色取推送結果與 SSL Check 裡較差的一個：不一致是紅色、連不到是橘色、舊版本是黃色。徽章寫出問題，例如「SSL Check 不一致」；裝置卡片與連線跟著變。適用所有設備（修訂 UI v2 W4-Q4） |

判讀：

- 顏色與綁定清單的 SSL Check 相同。沒檢查過、沒有設定位址時不算。
- 未推送、推送中、已回滾時只看推送結果：這時設備上本來就不是這張憑證，SSL Check 不一致是當然的，用紅色會蓋掉「已回滾」。
- 卡片裡每張憑證的推送結果與關聯清單的「最近一次推送」欄照舊只表示推送。
- 裝置卡片多一種「有舊版本」：最差的只是 SSL Check 看到舊版本時使用。

內容：只有前端 `topology.ts`、`useTopologyText.ts`、`TopologyNodeCard.vue`、`TopologyView.vue`、文字與文件；沒有改 API、推送、回滾與資料表。

結果：PR #113（2026-12-30 08:56 合併，main `d1e3a70`）。crx-dev 實測 7 項通過（2026-12-30 16:04），手動檢查 5 項併入 WP-4r 的清單。

## M5 WP-4r：憑證群組的名稱看得出位置，SSL Check 缺網域時先擋下

範圍：專案負責人 2026-12-30 16:04 的意見。Global 建立的群組開頭加 `g_`，VDOM 建立的群組結尾加 `_<VDOM>_certgrp`、`_<VDOM>_chaincagrp`；並詢問「無法確認」是不是因為 SSL Check 沒有帶網域。計畫 2026-12-30 16:07 核准（「群組留在 VDOM」）。分支 `feat/m5-wp4r-fortiadc-group-names`，從 main `d1e3a70` 開。

| 編號 | 決定 |
| --- | --- |
| R-1 | VDOM 的憑證群組：`crx-<Profile 名稱>_<VDOM>_certgrp`（原本是 `crx-<Profile 名稱>-<VDOM>_certgrp`，取代 WP-4p O-6 的寫法） |
| R-2 | VDOM 的中繼群組：`www-20270304_804-vd1_chaincagrp`（原本是 `www-804-vd1-20270304_chaincagrp`） |
| R-3 | Global 的中繼群組：`g_www-20270304_chaincagrp` |
| R-4 | 憑證群組一律建在 Virtual Server 所在的 VDOM，憑證放在 Global 時也一樣，所以 CertRoboX 不會在 Global 建立憑證群組 |
| R-5 | 中繼 CA 跟著中繼群組命名，只差結尾 `_chainca` |
| R-6 | 憑證本身的名稱不變，因為續簽時靠結尾的到期日分辨版本 |
| R-7 | 設備上已有的物件不改名；用舊名稱的綁定、清理與移除照常運作 |
| R-8 | 沒有開 VDOM 的設備名稱不變 |
| R-9 | 開了 VDOM 時，群組名稱最長 63 字；放不下時截短 Profile 或憑證的簡稱並加識別碼，`g_` 與 VDOM 一定完整。中繼 CA 仍照 35 字，VDOM 最多 10 字 |
| R-10 | 選到開著 Client SNI Required 的 Virtual Server 時，表單自動帶入「憑證的網域@IP:埠」 |
| R-11 | 這種 Virtual Server 的位址沒有網域時，表單提醒 |
| R-12 | 推送前從設備讀到 Client SNI Required 已開啟、位址沒有網域、而且連不到時，在改動設備之前停止（`confirm_needs_name`）。位址留空照舊，推送後讀回設備的設定 |

R-4 的理由：放在 Global 的群組每個 VDOM 都能選用，而且不能放 VDOM 自己的憑證，和「一個 Virtual Server 一個群組」不合。

判讀：

- 63 字由寫入探測 8 確認（2026-12-31 08:43，8.0.4，憑證群組與中繼群組各在 Global 與 `804-vd1`；64 字以上設備直接切掉、不回錯誤）。Client SSL Profile 與群組成員引用長名稱沒有另外探測；Connector 寫入後會重新讀取，不符就失敗，不會當作成功。
- 中繼 CA 的上限沒有探測，照憑證名稱的 35 字。沒有開 VDOM 的設備（含 7.6.8，沒有探測）名稱與長度都不變。
- R-12 只在連不到時停下。沒有送網域卻連得到，表示設備實際上接受，照常推送並比對。
- 憑證只有萬用字元網域時不能自動帶入，表單提醒由使用者填寫。
- 已存的綁定不會自動補上網域：編輯時看到提醒，沒有改就推送會停在改動設備之前。

內容：`backend/app/connectors/fortiadc.py`（名稱、清理）、`backend/app/agent/address_guard.py`、`runner.py`（推送前的檢查）；前端 `serverAddresses.ts`、`BindingDialog.vue`、文字；`docs/connectors/fortiadc.md`、`status.md`、README。沒有 migration，沒有增減 Connector 的方法，沒有改工作協定與 API；回滾的判斷不變，清理多認得新的名稱。

結果：PR #114（2026-12-31 09:03 合併，main `b5e4c39`）。crx-dev 實測結果待回報。手動檢查（2026-12-31 11:16）：第 5、7、8、11 項通過；第 4、9 項從設備移除後「無法確認」，憑證留在設備上（Client SNI Required 開著，移除後設備拒絕這個網域的連線，被當成連不到），由 WP-4s 處理；第 10 項取消，因為憑證群組都放在各自的 VDOM，沒有共用 Global 群組的情況，只由自動測試涵蓋。

## M5 WP-4n：Real Server SSL Profile 與 DNS over TLS／HTTPS 的憑證

範圍：專案負責人 2026-12-26 20:25、20:27 的意見：趁有實驗室設備，把 FortiADC 其他會用到憑證的功能一起做。計畫 2026-12-31 09:33 核准（「兩項都做」）。分支 `feat/m5-wp4n-fortiadc-direct-certs`，從 main `b5e4c39` 開。

| 編號 | 決定 |
| --- | --- |
| N-1 | 新增兩種服務：`server_ssl`（Real Server SSL Profile）與 `dns_tls`（DNS over TLS／HTTPS）。Connector 的介面方法不增減 |
| N-2 | 推送：匯入憑證、只改「選哪一張憑證」的欄位、讀回確認。失敗時改回原本的憑證；原本沒有憑證就改回空白 |
| N-3 | 憑證可選放在 Global 或該 VDOM，名稱規則同 WP-4p、WP-4r |
| N-4 | 不改內建的 Profile，也不自動複製；表單說明要先在設備上複製一份，並讓 Real Server Pool 改用它 |
| N-5 | 不開關 DNS over TLS／HTTPS，不改埠與介面 |
| N-6 | 從設備移除：先放回推送前的憑證（或空白），沒有其他設定使用時才刪除 |
| N-7 | 綁定清單一個 Profile 一列，SSL Profile 欄寫 `Server SSL` 與名稱，Virtual Server 欄列出經由 Real Server Pool 使用它的 Virtual Server |
| N-8 | DNS 一台設備（或一個 VDOM）一列，Virtual Server 與 SSL Profile 欄是「—」 |
| N-9 | 新增綁定用清單選 Profile，並顯示使用它的 Pool 與 Virtual Server |
| N-10 | DNS 的 SSL Check 位址是 `網域@IP:853` 或 `網域@IP:443`；留空以讀回設備設定確認 |
| N-11 | 綁到 Real Server SSL Profile 的憑證沒有「用戶端驗證」用途時提醒，不擋 |
| N-12 | 推送 Real Server SSL Profile 前提醒：後端不接受新憑證時網站會中斷，CertRoboX 看不出來 |
| N-13 | 這兩種服務不匯入中繼（設備沒有地方放）；憑證有中繼時提醒。核准時的寫法是「8.0.4 附上中繼」，2026-12-31 依寫入探測 9 修改 |
| N-14 | 設備沒有 DNS 憑證設定時，不列出這個服務，其他服務不受影響 |

寫入探測 9（2026-12-31 09:33，8.0.4 與 7.6.8）：

- `load_balance_real_server_ssl_profile` 的 `local_cert` 可以換、可以改回空白；VDOM 的 Profile 可以使用 Global 的憑證；使用中的憑證不能刪除（-23）。
- 8.0.4 的 `intermediate-ca-group` 屬於 C3D，設備回「成功」但沒有存；7.6.8 沒有這個欄位。
- DNS 的憑證在 8.0.4 是 `global_dns_server_security`，在 7.6.8 是 `global_dns_server_general`。

寫入探測 10（2026-12-31 11:17，兩台結果相同）：

- DNS 設定的寫入要帶 `?mkey=-1`；沒有或空的 `mkey` 回 HTTP 400。`PUT system_global` 不需要，管理介面憑證的寫法不必改。
- DNS over TLS 與 DNS over HTTPS 都關閉時，設備回「成功」卻不保留憑證；開啟時不能把憑證改回空白（-56），使用中的憑證不能刪除（-23）。
- 因此兩個都關閉時，推送在改動設備之前停下，表單提醒要先開啟（CertRoboX 不代為開啟，N-5）；N-2 的「改回空白」只用在 Real Server SSL Profile。

判讀：

- Real Server SSL Profile 的憑證是 FortiADC 對後端出示的用戶端憑證，依 TLS 的運作方式判斷，待實機確認。
- 沒有這張憑證的對外位址可以檢查，所以設備定義多一個「看不到的服務」（`DeviceDefinition.unseen`）：填 SSL Check 位址回 422 `binding_confirm_unseen`，結果以讀回設備設定確認。
- 推送前沒有憑證時，工作協定的前一個狀態帶 `empty`，回滾與移除據此改回空白。

內容：`backend/app/connectors/`（`fortiadc.py`、`base.py`、`devices.py`）、`agent/protocol.py`、`push/run.py`、`push/check_address.py`、`checker/certs.py`、綁定與憑證的 API（憑證版本多 `client_auth`）；前端 `directServices.ts`、`DirectPlacePicker.vue`、綁定表單與清單、推送對話框、拓撲圖、文字；`docs/connectors/fortiadc.md`、`status.md`、README。沒有 migration，沒有增減 Connector 的方法；**回滾多了「改回空白」**。不含 SAML、Health Check、Global Load Balance（WP-4o）。

結果：PR #115（2026-12-31 12:00 合併，main `a29c1c3`）。crx-dev 實測 10 項通過（2026-12-31 12:08）。

手動檢查：

- 第 5 項通過（2026-12-31 12:36，FADC-768，推送停在上傳憑證，設備未變更）。
- Real Server SSL 的項目（第 1～4、10 項，以及第 8、9 項中 Real Server SSL 的部分）延後：後端是 Ubuntu 與 AlmaLinux，等 Linux Server 的憑證推送完成後再測（專案負責人 2026-12-31 12:26）。
- 第 6、7 項與第 8、9 項其餘部分待執行。

## M5 WP-4s：從設備移除的確認、FortiADC 的物件名稱、SNI 開關

範圍：專案負責人 2026-12-31 11:16、11:19 的手動檢查意見。計畫 2026-12-31 11:50 核准（「照計畫，全部都做」）。分支 `feat/m5-wp4s-fortiadc-removal-names`，從 main `a29c1c3` 開。

原因：移除後，開著 Client SNI Required 的 Virtual Server 沒有這個網域的憑證，設備拒絕 TLS 握手。agent 把它當成連不到，重試到時間結束後判定「無法確認」，並停在刪除憑證之前。

| 編號 | 決定 |
| --- | --- |
| S-1 | 移除後連不到 SSL Check 位址時，讀回設備設定。已換回推送前的設定就算移除完成：`written_unconfirmed`、代碼 `binding_verified`（「已寫入，設備設定已確認」），並繼續清理。補充 WP-7 R-c 與 WP-4c T-8 |
| S-2 | 設備拒絕 TLS 握手時不再重試，步驟代碼 `remove_refused` |
| S-3 | 位址仍出示這張憑證，或設定沒有換回時，維持 `unconfirmed`，不刪除憑證 |
| S-4 | 開了 VDOM 時，Global 的憑證命名為 `g_<憑證簡稱>-<到期日>` |
| S-5 | VDOM 的憑證命名為 `<憑證簡稱>_<VDOM>_<到期日>`（取代 WP-4p O-8 的格式） |
| S-6 | 中繼群組跟著憑證群組：憑證放在 Global、憑證群組在 VDOM 時，中繼群組建在那個 VDOM，中繼 CA 留在 Global。管理介面與全域的憑證群組例外，中繼群組在 Global |
| S-7 | 開了 VDOM 時，名稱最長 63 字；仍放不下時截短憑證簡稱，識別碼緊跟在簡稱後面 |
| S-8 | 設備上已有的物件不改名，照常沿用、清理與移除 |
| S-9 | 新增綁定的開關在前，後面接「SNI-加一張其他網域憑證」，說明在開關下方 |
| S-10 | 同一張表單的「建立自己的憑證群組」「手動填寫」用同樣的排法 |
| S-11 | 綁定清單與「設備上的 Virtual Server」裡，Virtual Server 與 SSL Profile 的名稱用粗體 |

寫入探測 11（2026-12-31 11:53，8.0.4，`804-vd1`）：

- VDOM 的中繼群組可以放 Global 的中繼 CA，並給 VDOM 的憑證群組使用；使用中的憑證、中繼 CA 與中繼群組都不能刪除（-23）。
- 憑證與中繼 CA 的名稱 64 字仍完整保留，在 Global 與 VDOM 都一樣，也能放進憑證群組。手冊寫的是 35 字。

判讀：

- S-2 不用在管理介面：換憑證後 HTTPS 服務會重啟，那時也會拒絕握手，所以照舊重試。
- S-1 適用所有設備，因為判斷在 agent；讀回設定用的是 Connector 既有的 `read_binding()`。
- 沒有開 VDOM 的設備沒有探測過較長的名稱，維持 35 字與原本的格式。
- 名稱上限取 63 而不是 64，與群組一致。
- 憑證名稱已被設備上的其他憑證使用時拒絕，不再改用 `-global-` 的名稱（WP-4g）：Global 的名稱已有自己的開頭。
- 同名的中繼群組裡已經是同一組中繼時直接沿用，所以 WP-4s 之前的中繼不會重複匯入。

內容：`backend/app/agent/`（`runner.py`、`confirm.py`）、`backend/app/connectors/fortiadc.py`（名稱、中繼群組、清理）、`backend/app/push/last_read.py`（從名稱認出到期日）；前端 `SwitchField.vue`、`cellLines.ts`、綁定表單與清單、文字；`docs/connectors/fortiadc.md`、`status.md`、README。沒有 migration，沒有增減 Connector 的方法，沒有改工作協定；**改了從設備移除的判斷與清理的範圍**。

結果：PR #116（2026-12-31 12:37 合併，main `837d886`）。crx-dev 實測 11 項通過（2026-12-31 12:54），手動檢查 6 項待執行。

## M5 WP-4n2：設備的清單列出 DNS over TLS／HTTPS 與 Real Server SSL

範圍：專案負責人 2026-12-31 12:36 的意見（FortiADC 的「從設備讀取」不能只有 Virtual Server，還要考慮 DNS over TLS）。分支 `feat/m5-wp4n2-device-list-services`，從 main `837d886` 開。

- 卡片「設備上的 Virtual Server」改名「設備上使用憑證的服務」，原本的表下面加一張「DNS over TLS/HTTPS 與 Real Server SSL」。
- 欄位：服務（Real Server SSL 的第二行是 Profile 名稱）、使用狀況（DNS 是兩個服務的埠號或未開啟；Real Server SSL 是使用它的 Virtual Server）、VDOM（設備有 VDOM 時預設顯示）、使用中憑證、狀態。
- DNS over TLS 與 DNS over HTTPS 都沒開時，狀態是「要先在設備開啟」，因為這時設備不保留憑證，推送會停止（WP-4n）。
- 資料在 WP-4n 已經讀到，這次只有前端：`TargetInventoryCard.vue`、`directServices.ts`、`usePushLabels.ts`、`DirectPlacePicker.vue`、文字。後端、API、migration 都沒有改。

結果：PR #117（2026-12-31 合併，main `505e4a6`）。

## M5 WP-4n3：DNS over TLS／HTTPS 綁定的事先檢查與 SSL Check 位址

範圍：專案負責人 2026-12-31 12:41 的意見（不能用的要在新增前就擋下；選了 DNS over TLS 時自動帶入 `網域@IP:853`）。分支 `feat/m5-wp4n3-dns-binding-form`，接在 WP-4n2 之後。

- 當時推送停止的原因是設備上 DNS over TLS 與 DNS over HTTPS 都沒開（WP-4n），不是憑證不支援。DNS over TLS 沒有專用的憑證，一般伺服器憑證都可以。
- **新增前檢查**：上次讀取時兩個服務都沒開，表單不能新增綁定，並說明要先在設備開啟再按「從設備讀取」。憑證沒有「伺服器驗證」用途或已過期時也不能新增。已經存在的綁定仍可修改；手動填寫位置時不知道設備的狀況，由推送檢查。缺少中繼憑證維持提醒，因為設備本來就不能附上。
- **SSL Check 位址**：新增時帶入 `<憑證的第一個網域>@<管理位址的 IP>:<埠>`。埠用 DNS over TLS 的埠，沒開時用 DNS over HTTPS 的埠，讀不到時是 853。人工改過的內容不覆蓋。設備不告知 DNS 在哪個介面提供服務，所以 DNS 在別的介面時要自己改。`root` 以外的 VDOM、或埠與管理介面相同時不帶入，因為那個位址一定不對。
- 從位置開啟既有的 DNS 綁定時，表單顯示它原本的 SSL Check 位址；之前是空白，儲存會清掉。
- API 的憑證版本多一個唯讀欄位 `server_auth`（和 `client_auth` 相同的做法，由憑證內容即時判斷，讀不到時是 null）。沒有 migration；檢查在表單，API 的新增綁定沒有另外擋。

結果：PR #118（2026-12-31 14:20 合併，main `48179d1`）。crx-dev 實測 10 項通過（2026-12-31 14:27）。

手動檢查（2026-12-31 14:38，7.6.8）：憑證已上傳並套用到設備，但 SSL Check 連不到，結果「無法確認」。專案負責人決定 **DNS over TLS／HTTPS 標註「未實測」，之後再補測，不擋下一階段**；PR #117 與 #118 其餘的手動檢查一併延後。

## M5 WP-4t：強制推送、管理介面指紋自動更新

範圍：專案負責人 2026-12-31 11:19 的意見。指紋的決定 11:42，強制推送的決定 11:47（照計畫，並加上 T-13～T-15）。分支 `feat/m5-wp4t-force-push-pins`。

### 強制推送

| 編號 | 決定 |
| --- | --- |
| T-1 | 「立即推送」對話框加開關「強制推送」，預設關閉，每次推送各自決定，不記住 |
| T-2 | 打開時照樣執行 SSL Check 並顯示結果，但不擋下推送，也不因此回滾 |
| T-3 | 仍會停止或回滾：連不到設備、管理介面指紋不符、帳密錯誤、匯入或套用失敗、讀回的設定不是新憑證、SNI 的成員編號已被別人使用 |
| T-4 | SSL Check 通過是「成功」；沒通過是「已寫入，設備設定已確認」，並註明「強制推送，SSL Check 沒有通過」 |
| T-5 | 推送紀錄與稽核記下強制推送與操作人；權限與立即推送相同 |
| T-6 | 管理介面不提供 |
| T-7 | 適用所有設備 |
| T-13 | 推送前先連到設備並讀出目前使用的憑證；連不到、登入失敗或讀不到就停止，設備不變更 |
| T-14 | 從設備讀到的憑證值寫進推送紀錄與稽核，推送前、推送後各一筆；用在所有推送 |
| T-15 | 推送後從設備再讀一次，物件名稱與憑證值都要和新憑證相同才算完成；不同就回滾 |

**代價**：打開後，憑證真的換錯時網站可能中斷，CertRoboX 不會自動換回。打開開關時畫面會寫明。

### 管理介面指紋自動更新

取代 M4 WP-4 的 W4-d（不自動釘選）與 WP-7 的 R-d（移除後由人重新釘選）。

| 編號 | 決定 |
| --- | --- |
| T-8 | 釘選過的目標，設備出示的憑證與指紋不符時，自動改釘新的指紋，工作繼續 |
| T-9 | 從來沒有釘選過的目標不自動釘選，第一次仍由人確認 |
| T-10 | 每次自動更新都寫稽核（舊、新指紋，主體、簽發者、到期日，觸發的工作） |
| T-11 | 通知鈴列出「管理介面憑證已變更」 |
| T-12 | 同一個工作最多自動更新一次；再變就停止 |

專案負責人選「任何新憑證都自動接受」，不是建議的「只接受 CertRoboX 管理的憑證」，選擇時已知道風險：能攔截中控台與設備之間連線的人，可以冒充設備並收到管理員的 Token 或密碼。降低風險的做法寫在 `docs/connectors/` 各設備的說明。

### 判讀

- 指紋只在工作送出帳密**之前**檢查並更新一次（只做 TLS 握手，不帶帳密）；工作途中再變仍然停止。
- 管理位址（主機、埠、登錄 IP）改過的目標不自動更新，直到有人釘選或確認一次（`tls_pins_hold`）：新位址可能是另一台設備。
- 自動更新會取代原本全部的指紋，不是加上去；工作執行期間有人改過指紋或位址時，以人的為準。
- 自己把管理介面的憑證移除，也會改變設備出示的憑證，所以移除工作在換回後再看一次。看不到換回的憑證時保留舊指紋，讓下一個工作自動更新，不會變成「缺指紋」。
- 推送管理介面憑證失敗並回滾時，維持原本的規則（M4-Q16），保留舊指紋。
- 設備沒有提供憑證值時，強制推送的結果是「無法確認」，不回滾：設定已指向新物件，但沒有證據。
- 強制推送回滾後，以讀回的設定與推送前相同判斷是否回滾成功，不看 SSL Check。
- 一般推送在推送前的 SSL Check 已經看到新憑證、而且綁定沒有範圍時，不連設備就結束，所以沒有設備上的憑證值。
- FortiADC 不回報 SHA-256，改用序號、SHA-1 與公鑰 SHA-256，三項都要相同。FortiWeb 7.6 的 Server Policy 與 SNI 只回報序號，所以只比對序號（與匯入時的確認相同）。

內容：migration `0026`（`push_job.force`、`target.tls_pins_auto_at`、`target.tls_pins_hold`）；工作協定加選填欄位（`auto_pin`、`force`、`current`、`repinned`）；`backend/app/agent/`（`runner.py`、`readback.py`）、`backend/app/push/`（`auto_pin.py`、`run.py`）、FortiADC 的 `read_binding`；API `POST …/push` 的 `force`、推送工作與目標的新欄位、通知的 `pins`；前端推送對話框、工作明細、指紋卡片、通知鈴；`docs/ui/components/NotificationBell.md` 加第三組。沒有增減 Connector 的方法。**改了回滾的判斷與帳密送出前的指紋檢查，要人工審閱。** 未實機驗證。

結果：PR #119（2026-12-31 14:40 合併，main `03019fc`）。crx-dev 實測 11 項通過（2026-12-31 14:50），手動檢查 6 項待執行。

## M5 WP-4u：共用 Client SSL Profile 的 Virtual Server 一起換憑證

範圍：專案負責人 2026-12-31 15:28 發現兩個 Virtual Server 共用一個 Client SSL Profile、又使用內建群組時，沒有任何辦法新增綁定；15:32 表示多個網站共用一張萬用字元憑證的環境很多，要現在就做。計畫是外部檔案 `WP-4u-Plan.md`，2026-12-31 15:43 核准（「一起換」），同時決定 SSL Check 在這種情況只供參考。分支 `feat/m5-wp4u-fortiadc-shared-profile`，從 main `03019fc` 開。

| 編號 | 決定 |
| --- | --- |
| U-1 | 一個 Client SSL Profile 建立一個憑證群組，使用它的 Virtual Server 一起改用。不複製 Profile，不改 Virtual Server |
| U-2 | 開關寫明有幾個 Virtual Server，下面列出名稱；超過 5 個時列前 5 個與總數，推送對話框列出全部 |
| U-3 | 開關只在有差別時出現：目前的群組是內建的、全域的，或使用其他 Profile 的 Virtual Server 也在使用 |
| U-4 | **SSL Check 只供參考**：能不能推送看設備連線，有沒有完成看推送後從設備讀回的憑證值，和強制推送相同。位址填錯、缺網域、網域不符、推送後看不到新憑證，都只記錄與警告 |
| U-5 | 回滾與從設備移除時，Profile 改回推送前的群組，共用的 Virtual Server 一起回去，再刪除建立的群組 |
| U-6 | 推送對話框列出會一起換的 Virtual Server。共用時不顯示「強制推送」，因為規則已經相同 |
| U-7 | 一個位置列出的 Virtual Server 從 20 個提高到 100 個，位址欄位從 200 字提高到 8000 字。超過 100 個使用同一個 Profile 時不建立群組並說明原因 |

U-4 適用**所有**多個 Virtual Server 共用的憑證，包括原本就共用的群組與加一張憑證（SNI）。理由：共用的越多，越可能有一個 SSL Check 因為停用、防火牆或位址填錯而失敗，不應該擋住其他的更新。

**代價**：新憑證本身有問題時（例如網域不對），CertRoboX 不會因為 SSL Check 失敗而換回，要看警告並自己測試網站。

修訂先前的決定：
- WP-4p O-4（共用 Profile 時不建立群組）由 U-1 取代。當時是選擇不做，不是設備做不到。
- WP-4m 的「至少一個確認成功就保留，全部失敗才回滾」與結果「部分成功」，由 U-4 取代；舊的推送紀錄照原樣顯示。
- WP-4e、WP-4k K-5、K-6 與 WP-4r 的「改動設備之前就停下」，共用時改成只記錄。只有一個 Virtual Server 使用時不變，要忽略就用強制推送（WP-4t）。儲存綁定時，SNI 位址要有新憑證的網域這項檢查不變。

判讀：
- 是不是共用，以設備當下的清單為準，不是以綁定存了幾個位址；讀不到清單時才看綁定。
- 設備沒有提供憑證值時是「無法確認」，不回滾（同 WP-4t）。
- SSL Check 沒通過的結果是「已寫入，設備設定已確認」，不列在通知鈴（同強制推送）；綁定清單上每個 Virtual Server 仍顯示自己的狀態。
- 從設備移除的判斷不變（WP-4s）。

內容：`backend/app/agent/runner.py`（共用的判斷與結果）、`protocol.py`（兩個長度上限）、`backend/app/connectors/base.py`、`fortiadc.py`；前端 `VirtualServerPicker.vue`、`BindingDialog.vue`、`PushDialog.vue`、`PushJobDetailView.vue`、`targets.ts`、`pushJobs.ts`、`usePushLabels.ts`、文字；`docs/connectors/fortiadc.md`、README。沒有 migration，沒有增減 Connector 的方法。**改了推送結果與回滾的判斷，要人工審閱。** Profile 改用新群組再改回去已用寫入探測 7 在 8.0.4 確認；兩個 Virtual Server 共用的完整推送**還沒有實機驗證**。

結果：PR #120（2026-12-31 16:36 合併，main `4756fc3`）。crx-dev 實測 9 項通過（2026-12-31 16:51），手動檢查 4 項進行中。

### 縮短畫面文字（2026-12-31 16:57）

專案負責人在手動檢查時表示說明太長，指定了文字。分支 `feat/m5-wp4u-short-texts`，只改前端，推送的規則不變。

- 新增綁定的開關下面只用清單列出 Virtual Server（超過 5 個時最後一行寫總數），不再說明開啟與關閉的差別。只有一個 Virtual Server 時，開關下面沒有文字。
- 「設備上的位置」下面的框只寫「推送時建立憑證群組」與群組名稱（取代 WP-4p O-2 的長說明）；改哪一個 Profile 由上面的階梯圖表示。
- 立即推送只列出共用憑證的 Virtual Server，再寫「強制推送」與「每個 Virtual Server 的 SSL Check 需獨立設定」。
- SSL Check 位址下面的提示也縮成只列出其他共用的 Virtual Server。

SSL Check 只供參考、失敗時不換回的完整說明在 README 與 `docs/connectors/fortiadc.md`。

### 下一步（2026-12-31）

- FortiADC 還沒做的手動檢查標註「未實測」，之後再補測，不擋下一階段（專案負責人 14:38）。
- 專案負責人 14:41 決定先回頭完成 FortiGate VDOM：程式在 WP-3（PR #89）與 WP-3d（PR #94）已完成，剩 FortiGate 40F（VDOM `root` 與 `vd1`）的實際推送。
