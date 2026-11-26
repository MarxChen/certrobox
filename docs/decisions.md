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
| 轉發標頭信任範圍 | ~~api 用 uvicorn `--forwarded-allow-ips=${CRX_INGRESS_SUBNET}`~~（M1a 起改由 app 判斷，見下方「來源 IP 判定」）；nginx 覆寫（不附加）X-Forwarded-For 與 X-Real-IP | 對應 design.md「來源 IP 判定」：只信任 crx_ingress 上 nginx 的轉發標頭 |
| 設定傳遞 | Compose 以 `environment:` 插值傳入，不用 `env_file:` | 可用 `--env-file` 指定任意檔案啟動，也避免把 .env 內所有變數都塞進每個容器 |
| 版本號來源 | release-please `simple` 類型，manifest 起始 `0.0.0`、`initial-version: 0.1.0`（尚無 release tag 時，首版預設為 1.0.0）、`bump-minor-pre-major: true`；以 generic 標記同步 `backend/app/__init__.py` 的 `__version__`（/health 回傳此版本） | 前後端與映像共用一個系統版本號；`pyproject.toml` 與 `package.json` 的版本不對外使用，維持 0.0.0 |
| /health | 只做 liveness，不檢查資料庫與佇列 | 容器健康檢查與測試都不依賴外部服務；readiness 檢查之後再加 |

## M1a 帳號與權限（2026-11-25）

範圍：tenant → site 兩層、RBAC、本機登入 + TOTP、帳號信任 IP、audit_log。外部身分登入（SAML / OIDC）只預留結構，於 M1c 實作。

### 身分與登入

| 議題 | 決定 | 理由 |
| --- | --- | --- |
| 登入流程架構 | 拆成「主要驗證 provider」（`app/auth/providers/`，本次只有 local）加上共用後段 `app/auth/login_flow.py`：帳號狀態 → 信任 IP → 主要驗證結果 → TOTP 政策 → 建立 session → 稽核 | design.md「登入流程做成可擴充的 provider 介面」；M1c 只需新增 saml / oidc provider 與回呼路由，所有 provider 共用同一套規則 |
| 緊急本機帳號 | 系統管理員永遠可用 local provider 登入（密碼 + TOTP）；M1c 不得提供關閉選項 | design.md「緊急帳號…不可關閉」 |
| 預留 SSO 結構 | 建立 `user_identity`（`provider_type`、`provider_id` 可空、`subject`、`email`、`last_login_at`；`(provider_type, provider_id, subject)` 以 `NULLS NOT DISTINCT` 唯一）；`app_user` 加 `email`（citext，可空；同 tenant 內、平台帳號間各自唯一）；`password_hash` 可空（純 SSO 帳號） | `tenant_idp` 與 `provider_id` 的外鍵留到 M1c |
| 失敗回應 | 所有登入失敗都回同一個 401 `login_failed`；真正原因只寫入稽核 | design.md「畫面只顯示登入失敗，不透露原因」 |
| 時間差 | 每次登入嘗試都跑一次 argon2：未知帳號、停用、鎖定、來源 IP 不符時對 dummy hash 驗證 | 回應時間不洩漏是哪一項檢查失敗 |
| 鎖定 | 密碼或 TOTP 連續錯誤 5 次鎖 15 分鐘（`CRX_LOGIN_MAX_FAILURES`、`CRX_LOGIN_LOCKOUT_MINUTES`），寫稽核 `account.locked` | 防暴力破解 |
| 信任 IP 被拒不計次 | 因來源不在信任清單而被拒的登入**不累加** `failed_login_count`、不觸發鎖定，只寫稽核 | 避免外部來源故意輸錯把帳號鎖住 |
| TOTP | RFC 6238（30 秒、6 位數、SHA-1），容許前後各 1 個時間步；記錄最後使用的時間步，同一組碼不能重用；兩段式登入的 challenge 5 分鐘有效、綁定來源 IP | 與一般驗證器 App 相容；防重放 |
| `require_admin_totp` | 適用 **system_admin、tenant_admin、site_admin**；開啟後未綁 TOTP 的管理員登入只拿到「限綁定 TOTP」的受限 session，且不能自行停用 TOTP | design.md「管理員強制 TOTP」；operator / readonly / auditor 不受此政策影響 |
| 必須改密碼 | 管理員建立或重設的密碼一律標 `must_change_password`；改完前 session 只能改密碼 | 初始密碼經人轉交 |
| 密碼政策 | argon2id（argon2-cffi 預設參數），12–1024 字元；參數升級時登入成功即重新雜湊 | 上限避免超長輸入拖慢雜湊 |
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

- **SAML / OIDC 與 `tenant_idp` 於 M1c**（含 xmlsec、回呼網址、email 網域綁定、首次登入自動建立帳號）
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
| 未登入 | 存在 localStorage（`crx.theme`、`crx.tableDensity`）；登入後以帳號設定為準並同步回 localStorage，登出後沿用最後的選擇 | 登入頁也能用使用者的主題，首次繪製不閃爍 |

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
| 版面 | 頂欄、側欄為玻璃（`glass-fill` + blur）；側欄 220px、收合 64px 只顯示圖示，選取項目 `bg-200` 底加左側 2px `accent`；手機寬度預設收合；登入頁不顯示頂欄，改為大尺寸標誌 + 標語 + 主題切換 | 規範「版面」 |
| 首頁 KPI | 既有的系統狀態改為 KPI 磚（API 狀態、版本、最後檢查時間），不新增資料 | KPI 磚先有實際用處，Dashboard 里程碑再加憑證指標 |

### 狀態對應

| 畫面 | 值 → 狀態 |
| --- | --- |
| 首頁 API 狀態 | 正常 → `valid`、檢查中 → `running`、無法連線 → `critical` |
| 稽核結果 | 成功 → `valid`、失敗 → `urgent`（橘）；紅色保留給推送 / 回滾失敗這類需要立刻處理的事 |
| 使用者 | 啟用 → `valid`、停用 → `unknown`、鎖定 → `urgent`、須變更密碼 → `soon`；清單每列只放一個主狀態（停用 > 鎖定 > 啟用） |
| TOTP | 已啟用 → `valid`、未啟用 → `unknown` |

角色、「本人」等非狀態的標籤維持中性 tag。

