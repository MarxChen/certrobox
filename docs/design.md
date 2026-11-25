# CertRoboX 憑證派送與檢測平台 — Workflow 與系統元件設計 v3

Nov 5, 2026 · @Marx

**版本 v3**（2026-11-25）：新增外部身分登入（SAML 2.0、OIDC 含 Google）：客戶層級 IdP 設定、email 網域綁定、帳號綁定與選配自動建立、MFA 與信任 IP 規則、緊急本機帳號；資料模型新增 tenant\_idp、user\_identity；分期開發 P1 加入外部身分登入。

**版本 v2**（2026-11-06）：新增派送代理 crx-agent 與三種部署模式、appliance VM + Docker、系統維運（一鍵更新、備份、稽核 Log）、容器與 Docker 網路（crx-docker、預設 10.77.77.0/24）、帳號信任 IP；統一命名：crx-runner → crx-agent、原 crx-agent → crx-docker、crx\_edge → crx\_ingress。

| 名稱 | 用途 |
| --- | --- |
| `crx` | 主機上的維運指令 |
| `crx-agent` | 派送代理：推送、確認、檢測 |
| `crx-docker` | 主機上唯一能操作 Docker 的服務 |
| `crx_ingress` / `crx_internal` / `crx_egress` | Docker 網路：入口 / 內部 / 出口 |

## 目標與範圍

本平台把「憑證保管 → 推送 → 連線確認 → 失敗自動換回 → 通知追蹤」做成一條可稽核的流程，並附帶一個可檢測線上站台與憑證檔的檢測工具。功能參考 jt-ipam 的憑證派送模組，但改為以 Site 分區、以推送（Push）為主，並補上 jt-ipam 沒有的「定期掃描偵測飄移」。

| 項目 | 本期 | 說明 |
| --- | --- | --- |
| WebUI 與 Site 分區 | 做 | 每個 Site 有自己的憑證、推送目標、通知與權限 |
| 憑證匯入、保管、檢視、下載 | 做 | 上傳檔案、貼 PEM、PFX/P12、自簽（可編輯內容）、CSR |
| 推送 + 前後確認 + 自動換回 | 做 | 10 類設備/系統，見「各設備推送方式」 |
| Dashboard | 做 | 各 Site 憑證總表與狀態 |
| 重新簽發流程 | 做 | 以「換證任務」追蹤整批換證 |
| 通知與追蹤 | 做 | 事件、管道、處理狀態 |
| 憑證檢測（線上 + 檔案） | 做 | 結果頁參考 TWCA SSL 憑證檢測 |
| 派送代理（Agent） | 做 | crx-agent 執行所有推送與確認；支援全合一、客戶端、公司端三種部署模式（見「派送代理與部署模式」） |
| ACME 自動申請 | 不做 | 後期選項 |

**部署**：單台 VM。同一套程式碼支援兩種模式：公司內部一台服務多個客戶（多租戶，客戶可自行登入、只看自己的 Site），或在客戶環境各裝一套（單租戶，以我們打包的 appliance VM 交付，客戶不碰作業系統）。檢測功能只在內部使用，不對外公開。

## 整體架構

&#91;embedded content: 系統架構 · 平台內 13 個元件與 3 類外部對象\]

使用者只接觸 Web UI；所有對設備與網站的連線都由平台底層的 Connector 與 TLS Probe 發出。TLS Probe 同時服務推送前後確認、定期掃描與檢測頁，三者的判斷結果一致。

## 派送代理與部署模式

推送與推送前後確認一律由派送代理 **crx-agent** 執行；中控台負責憑證保管、排程、UI、稽核與通知。同一份程式碼支援三種部署模式，差別只在 crx-agent 放在哪裡、怎麼連到設備。

| 模式 | 中控台 | crx-agent | 適用 |
| --- | --- | --- | --- |
| A 全合一 appliance | 客戶端 | 內建在同一台 | 不能連網際網路的單位；以離線包更新 |
| B 中控台 + 客戶端代理 | 公司 | 客戶內網（私有 IP），主動連出 TCP/443 | 客戶可上網、不開任何對內規則 |
| C 中控台 + 公司端代理 | 公司 | 公司端，每客戶一個，內含該客戶的 VPN | 客戶不裝東西，但提供無需互動驗證的 VPN 帳號 |

### 中控台的對外入口（模式 B、C）

| 用途 | 網域（示意） | 路徑 | 來源限制 |
| --- | --- | --- | --- |
| 管理畫面 | console.example.com | 經 Cloudflare 代理（CDN） | 中控台只允許 Cloudflare IP 範圍連入；再由帳號信任 IP 限制使用者 |
| 代理連線 | agent.example.com | DNS only，直連中控台 | 只允許各客戶登錄的公網 IP，不對整個網際網路開放 |

- **兩層來源限制**：第一層是中控台主機防火牆，只放行所有客戶登錄的公網 IP 連 443；第二層在程式內，每個 crx-agent 的憑證綁定所屬客戶的 IP 清單，A 客戶的憑證從 B 客戶的 IP 連進來會被拒絕。公網 IP 可填網段，變更寫入稽核。
- **管理畫面與代理入口要分開**：最好用兩個不同的公網 IP。若只有一個 IP，nginx 以網域區分，且管理畫面只接受 Cloudflare IP 來源，避免客戶 IP 繞過 Cloudflare 直連管理畫面。
- **mTLS**：agent.example.com 在 TLS 交握階段就要求用戶端憑證，沒有憑證的連線進不到程式。

### 連線方式

crx-agent 與中控台之間只傳「工作指令與結果」，不提供網路層存取。連線層設計成可替換，工作協定與安全機制不論走哪種連線都相同。

| 連線方式 | 版本 | 說明 |
| --- | --- | --- |
| WebSocket over TCP/443 + mTLS | 第一版，**預設** | 長連線加心跳，工作即時送達 |
| HTTPS 定時詢問（long polling） | 第一版，自動備援 | WebSocket 反覆被客戶 Proxy 或防火牆切斷時自動改用；也可手動指定 |
| 虛擬網路（WireGuard、Headscale） | 後期選配 | 只當作「連線路徑」：crx-agent 仍用同一套協定，只是經虛擬網路連到中控台；存取控制只允許到 crx-agent 本身，不開客戶內網路由 |

虛擬網路列為後期選配的原因：WireGuard 只走 UDP，常被客戶擋；要另外維運一套系統；每多一種連線測試組合就加倍。真的有客戶指定時，優先選自架的 Headscale（BSD 授權）或純 WireGuard，不依賴外部 SaaS。

### 安全設計

- **註冊**：中控台產生一次性、短效的註冊碼；crx-agent 安裝時在本機產生金鑰對，送出 CSR，中控台簽發用戶端憑證並綁定客戶、Site 與允許的公網 IP；可隨時撤銷，憑證到期前自動更新
- **工作簽章**：中控台送出的每個工作都簽章，crx-agent 驗證後才執行
- **端對端加密**：私鑰與設備帳密用該 crx-agent 的公鑰加密後才送出；crx-agent 只在記憶體中使用，工作結束即清除、不落地。即使傳輸層被客戶防火牆解密檢查，內容仍看不到、改不了
- **crx-agent 本地政策**：只連登錄過的設備 IP、只接受定義過的工作類型；客戶可設「只在維護時段執行」或「需本地核准」。中控台即使被入侵，也不能把 crx-agent 當跳板
- **斷線**：工作留在中控台佇列，crx-agent 連回後才執行；斷線超過設定時間開事件通知
- **更新**：中控台更新後推送新版 crx-agent；crx-agent 驗證簽章後自我更新，失敗自動換回舊版
- **中控台是高價值目標**：模式 B、C 下，管理員強制 TOTP 與帳號信任 IP 從建議變成必要

### crx-agent 的形式與安裝注意

- **模式 A**：就是 appliance 內的 worker，走本機通道，協定相同
- **模式 B**：一台小 VM（Ubuntu 26.04 + 一個 crx-agent 容器），或裝在客戶既有的 Docker 主機；支援經客戶 HTTP Proxy 連出；一個客戶可有多個 crx-agent，各自對應 Site
- **模式 C**：公司端每客戶一個 crx-agent 容器，各自獨立的網路空間，客戶之間網段重疊也不衝突；VPN 用 strongSwan（IPsec）或 openconnect（FortiGate SSL VPN、GlobalProtect），只支援不需互動驗證的帳號；VPN 需 SAML / OTP 時只能人工連線後手動推送
- **客戶端 SSL 深度檢測**：會讓 mTLS 失敗，安裝檢查清單要請客戶把 agent.example.com 列為例外

## 系統與元件清單

建議技術棧與 jt-ipam 對齊（Python 3.13 + FastAPI + PostgreSQL 18 + Vue 3，以 Docker 封裝在 appliance VM 內），日後要整合或參考其程式碼成本最低。所有對外連線（推送、確認、檢測）都由 Worker 執行，API 本身不直接連設備。

| 元件 | 建議技術 | 職責 |
| --- | --- | --- |
| Web UI | Vue 3 + TypeScript + Naive UI | Site 切換、憑證庫、推送目標、Dashboard、檢測頁、通知中心 |
| API Server | FastAPI + SQLAlchemy 2 + Pydantic v2 | 登入（本機 / LDAP / SAML）、TOTP、RBAC（依客戶 / Site）、多租戶隔離、REST API |
| Cert Vault（憑證保管） | Python `cryptography` | 解析 PEM/DER/PFX/P7B、密鑰配對檢查、版本管理、格式轉換下載 |
| Key Encryption | AES-256-GCM 信封加密 | 私鑰以 DEK 加密，DEK 再由主金鑰（檔案 / HashiCorp Vault / HSM）加密 |
| PKI Toolkit | Python `cryptography` | 自簽憑證（可編輯 Subject、SAN、EKU、有效期、金鑰類型）、CSR 產生、自建 CA |
| Chain Builder | AIA 抓取 + 本機信任庫 | 補齊中繼憑證、排序、辨識交互憑證 |
| Job Orchestrator | Valkey 9 + arq | 推送工作狀態機、重試、維護時段、同一目標互斥鎖 |
| Scheduler | APScheduler（或 Celery beat） | 到期掃描、定期端點探測、信任庫更新、每日摘要 |
| Connector Plugins | 每種設備一個 Driver | 統一介面：`precheck` / `upload` / `bind` / `commit` / `rollback` / `cleanup` |
| TLS Probe Engine | `ssl` socket + `cryptography`（必要時 `sslyze`） | 取得伺服器送出的完整憑證鏈、TLS 版本、SNI；推送確認與檢測共用 |
| Checker Service | TLS Probe + 驗證規則引擎 | 線上站台與憑證檔檢測、各平台信任判斷、伺服器類型推測 |
| Trust Store Manager | 定期下載並版本化 | Microsoft、Apple、Chrome Root Store、Mozilla NSS、Android 各自的根憑證清單 |
| Monitor / Drift Scanner | Scheduler + TLS Probe | 定期連到每個端點，比對實際憑證與應有版本，偵測「有人直接在設備上改」 |
| Notification Service | Apprise 或自寫 | 本期 Email、LINE Messaging API、Telegram；其他管道保留介面 |
| Audit Log | PostgreSQL append-only + 雜湊鍵 | 所有變更、含私鑰下載、推送、登入；可轉送 SIEM / FortiAnalyzer |
| Database | PostgreSQL 18（容器） | 所有資料與加密後的私鑰、設備帳密 |
| Reverse Proxy | nginx | TLS 終結、靜態檔、限流 |
| 主機型 Agent（後期） | Bash / PowerShell | 保留 Pull 模式介面，本期不做 |
| crx-docker / crx 指令 | 主機上的系統服務 + CLI | 唯一碰 Docker 的元件：系統狀態、白名單容器動作、網路套用與限時還原、一鍵更新、備份還原 |
| crx-agent（派送代理） | Python，與 Connector Plugins、TLS Probe 同一份程式碼 | 執行推送與確認；模式 A 內建於 worker，模式 B / C 獨立部署、主動連出 443 |

## 資料模型

核心觀念是「Binding」：一張憑證的某個版本，綁在某個目標的某個服務上，並有一個確認位址。推送、掃描、Dashboard 都以 Binding 為單位計算狀態。

| 資料表 | 主要欄位 | 說明 |
| --- | --- | --- |
| tenant | 名稱、聯絡人、預設通知規則、到期門檻、登入方式 | 客戶；資料與權限的隔離邊界（單租戶模式只有一個） |
| site | tenant、名稱、類型（機房 / 地點 / 單位）、維護時段、通知規則覆寫 | 客戶底下的機房或地點；管理與維護時段的單位 |
| certificate | site、名稱、標籤、到期通知天數、目前版本 | 邏輯上的「一張憑證」（如 `*.moa.gov.tw`） |
| cert\_version | 葉憑證、中繼鏈、加密私鑰、SHA-256 指紋、簽發者、序號、有效期、SAN、來源（上傳/自簽/CSR）、`key_reused` | 每次更新都是新版本，舊版保留供回滾 |
| csr\_request | 金鑰類型、Subject、SAN、加密私鑰、狀態 | 重新簽發時由系統產生私鑰，憑證回來後自動配對 |
| target | site、類型（FortiGate…）、管理位址、加密帳密（唯寫）、VDOM / vsys / 節點等參數 | 一台設備或主機 |
| binding | target、服務（management / sslvpn / …）、certificate、確認位址 `host:port@ip`、自動推送開關、目前版本、實測指紋 | 推送與掃描的最小單位 |
| push\_job | binding、目標版本、狀態、推送前/後指紋、各步驟紀錄、觸發人、所屬換證任務 | 一次推送工作 |
| probe\_result | 端點、時間、TLS 版本、送出的憑證鏈、判斷結果 | 推送確認、定期掃描、檢測共用 |
| renewal\_campaign | 名稱、篩選條件（如舊中繼憑證）、包含憑證、進度、期限 | 重新簽發整批追蹤 |
| event / incident | 類型、嚴重度、關聯物件、處理人、狀態（開啟/已確認/已解決） | 通知與追蹤 |
| notify\_rule / channel | 事件類型 × 管道 × Site | 誰在什麼事件收到什麼通知 |
| audit\_log | 時間、使用者、來源 IP、動作、物件、理由、前一筆雜湊 | 只增不改 |
| trust\_store | 平台、版本日期、根憑證指紋清單 | 檢測用 |
| user\_trusted\_ip | 帳號、IP 或網段（CIDR）、備註、建立者、建立時間 | 每個帳號最多 10 筆（可調）；為空表示不限制 |
| tenant\_idp | tenant（空值表示系統層級）、類型（saml / oidc）、名稱、IdP metadata 或 issuer、client id、加密的 client secret、允許的 email 網域、自動建立開關與預設角色、是否另要求 TOTP、啟用狀態 | 客戶的外部身分來源設定 |
| user\_identity | 帳號、tenant\_idp、外部識別（NameID / sub）、email、最後登入時間 | 帳號與外部身分的綁定；同一個 IdP 的識別值不可重複 |
| agent | 客戶、對應 Site、模式（A / B / C）、用戶端憑證指紋、公鑰、允許的公網 IP、連線方式、版本、最後連線時間、狀態 | 派送代理；binding 加一個「由哪個 agent 執行」欄位 |

## Workflow A：憑證匯入、保管、檢視與下載

每次匯入都要先通過驗證才存成新版本；私鑰只以加密形式落地，PFX 密碼用完即丟。

**A1. 匯入入口**

- 上傳檔案：`.crt` / `.cer` / `.pem` / `.der` / `.p7b` / `.key`，可一次拖入多個檔，系統自動分辨葉憑證、中繼、私鑰
- 貼上 PEM：憑證、中繼鏈、私鑰分欄或合一欄貼上皆可
- PFX / P12：輸入密碼解開，取出憑證、私鑰、中繼憑證；密碼不儲存、不寫入稽核
- 自簽憑證：表單可編輯 Subject（CN/O/OU/L/ST/C）、SAN（DNS/IP）、金鑰類型（RSA 2048/3072/4096、ECDSA P-256/P-384）、有效期、Key Usage / EKU、是否為 CA；可選「自簽」或「由平台內部 CA 簽發」
- 產生 CSR：系統產生私鑰與 CSR，日後上傳 CA 簽回的憑證時自動配對
- 更新既有憑證：私鑰可留空，沿用上一版並檢查是否成對（記錄 `key_reused`）

**A2. 匯入驗證（任一項失敗即拒絕或警告）**

1. 解析格式，辨識葉憑證（非 CA、有 SAN 的那張）
2. 比對公鑰確認私鑰與憑證成對
3. 建立憑證鏈：缺中繼時依 AIA 或本機信任庫一鍵補齊；依簽發關係重新排序；標示交互憑證
4. 檢查有效期、金鑰長度、簽章演算法（拒絕 SHA-1、RSA < 2048）
5. 若指紋與現有版本相同，不建新版本
6. 私鑰以 AES-256-GCM 加密後寫入，寫入稽核（註明來源格式、是否沿用私鑰）

**A3. 檢視**

- 清單：網域、簽發者、到期日、剩餘天數（依門檻上色）、版本數、綁定目標數、是否全部已換上最新版
- 篩選：Site、簽發者（含張數，自簽獨立列出）、中繼憑證、到期區間、標籤、文字搜尋
- 明細頁：各版本的憑證鏈圖（與檢測頁同一元件）、綁定列表、推送歷程、稽核紀錄

**A4. 下載**

| 格式 | 內容 | 含私鑰 | 稽核 |
| --- | --- | --- | --- |
| cert | 葉憑證 PEM | 否 | 一般紀錄 |
| chain | 中繼憑證 PEM | 否 | 一般紀錄 |
| fullchain | 葉 + 中繼 PEM | 否 | 一般紀錄 |
| DER | 葉憑證 DER | 否 | 一般紀錄 |
| key | 私鑰 PEM | 是 | 強制紀錄 + 填寫理由 + 重新驗證 TOTP |
| 合併檔 | fullchain + key 單一 PEM（HAProxy 等用） | 是 | 同上 |
| PFX | PKCS#12，下載時設密碼，可選 AES-256 或舊版 3DES 相容 | 是 | 同上 |

## Workflow B：推送、確認與自動回滾

原則：推送前連得到、推完卻不是新憑證，就自動換回原本的並再確認一次；推送前就連不到的，只標「未確認」不換回。舊憑證物件在設備上一律保留，回滾只是「重新綁回舊物件」，不需重新上傳。

**觸發方式**：手動「立即推送」、新版本建立後自動推送（預設關閉，可限定在 Site 維護時段）、換證任務排程。同一目標同時只跑一個工作。

**步驟**

1. **Precheck**：用確認位址（`host:port@ip`，帶 SNI）做 TLS 連線，記下目前的葉憑證指紋與完整鏈；同時用管理 API 讀出目前綁定的憑證物件名稱（回滾要用）。若實測已是目標版本，直接標「已是最新」結束。
2. **Upload**：匯入中繼/根憑證到 CA 庫（若設備需要），再匯入新憑證與私鑰。物件命名規則建議 `<憑證簡稱>-<到期日 yyyymmdd>`，不覆蓋舊物件。
3. **Bind**：把服務（management / sslvpn / server policy…）改指向新物件。
4. **Commit / Reload**：Palo Alto 需 commit（只提交本帳號變更，有他人未提交變更則中止）；Aruba 需 `write memory`；Linux 執行指定的 reload 指令。
5. **Postcheck**：等待服務重啟，以退避重試連線（次數與間隔可依設備類型設定），比對實測指紋是否等於新版本，並檢查送出的鏈是否完整。
6. **結果判定**：見下表。
7. **Cleanup（延後）**：成功後 N 天（可設定）無異常，再刪除設備上更舊的憑證物件，保留前一版。

| Precheck | Postcheck | 結果 | 動作 |
| --- | --- | --- | --- |
| 連得到 | 是新憑證 | 成功 | 通知「已換上」 |
| 連得到 | 不是新憑證或連不到 | 失敗 → 回滾 | 綁回舊物件 → commit/reload → 再確認是舊指紋 |
| 連得到 | 回滾後仍不是舊憑證 | 回滾失敗 | 最高嚴重度告警，鎖定該目標禁止自動推送 |
| 連不到 | 連不到 | 未確認 | 不回滾，標示待人工確認 |
| 連不到 | 是新憑證 | 成功（推送前不可達） | 通知並註記 |
| 上傳或綁定時 API 錯誤 | — | 失敗（未變更） | 確認綁定未改；依設定 1 小時後重試 |

&#91;embedded content: 推送流程 · 三個判斷點、四種結果\]

只有「推送前連得到」才會觸發回滾；回滾後仍不是舊憑證即為緊急事件，並鎖定該目標的自動推送。

## 各設備推送方式

每種設備一個 Connector，實作同一組介面。下表的 API 路徑與設定鍵是設計方向，各版本差異需在測試機上逐一驗證後再定稿。每台設備建議建立專用、最小權限的 API 帳號。

| 設備 | 服務 | 連線方式 | 匯入與綁定重點 | 確認位址 |
| --- | --- | --- | --- | --- |
| FortiGate | management / sslvpn / captive portal | REST API token（支援 VDOM） | `monitor/vpn-certificate/local/import`（PKCS12 或 cert+key），中繼匯入 CA 庫；綁定 `system global admin-server-cert`、`vpn.ssl settings servercert`、`user setting auth-cert` | 管理埠、SSL VPN 埠、Captive Portal 埠（預設 1000/1003）各自確認 |
| FortiWeb | management / Server Policy | REST API v2 token | 匯入 Local Certificate（中繼放 Intermediate CA Group）；更新管理介面憑證與 Server Policy 的 Certificate（含 SNI 清單） | 管理埠、各 Server Policy 的 VIP:443 + 網域 |
| FortiADC | management / Server Policy | REST API token | 匯入 Local Certificate，更新 Local Cert Group 或 Client SSL Profile；管理介面憑證另設 | 管理埠、Virtual Server VIP |
| FortiAnalyzer | management | JSON-RPC API | 匯入 `system certificate local`，更新管理介面 HTTPS 憑證 | 管理埠 |
| FortiClient EMS 7.4.7+ | ALL（Web、EMS 連線等） | EMS API；若無對應 API，改 WinRM/SSH 主機層替換 | 上傳 PFX 至 Server 憑證設定；HA 架構需對每個節點確認 | Web 管理埠、客戶端連線埠（8013） |
| Palo Alto | management / GlobalProtect | XML API key（單機或 Panorama） | `type=import category=keypair format=pkcs12`（私鑰以隨機密碼加密）；更新 SSL/TLS Service Profile；partial commit（只提交本帳號），失敗則 revert 候選設定。Panorama 模式：匯入 Template（或 Template Stack），commit 到 Panorama 後 push 到裝置群組，再逐台確認；裝置本地若有覆寫設定先提示 | 管理介面、GP Portal / Gateway |
| Aruba MM & MD（AOS 8） | management / captive portal | REST API（或 SSH CLI） | 上傳 PFX 後 `crypto pki-import pfx ServerCert`；`web-server profile` 的 `switch-cert` 與 `captive-portal-cert`；推送前先讀取設定階層與 web-server profile 所在節點，由使用者選擇匯入與套用層級，並列出受影響的 MM / MD | 每台 MM、MD 的管理埠與 Captive Portal 位址 |
| Proxmox VE | management | PVE API token | `POST /nodes/{node}/certificates/custom`（`force=1`、`restart=1`）；叢集需逐節點做 | 各節點 `:8006` |
| Ubuntu | 指定目的 folder | SSH 金鑰 + SFTP（記住主機金鑰） | 寫入指定檔名與格式、檔案權限/擁有者、先備份舊檔；可設測試指令（如 `nginx -t`）與 reload 指令 | 可選填 `host:port@ip` |
| AlmaLinux | 指定目的 folder | 同 Ubuntu | 同 Ubuntu，另加 `restorecon` 修正 SELinux context | 同 Ubuntu |
| ClearPass（CPPM） | HTTPS / RADIUS（EAP） | REST API（OAuth2 client） | 依叢集節點逐台更換 Server Certificate（PKCS12）；部分版本的 API 需以 URL 提供 PFX，平台要產生一次性、短效的下載連結；需實機確認 | HTTPS 以 TLS 連線確認；RADIUS 憑證以 API 讀回指紋，可選 eapol\_test 實測 |

Linux 類的「回滾」是把備份檔搬回並再執行 reload；未填確認位址時只做「寫檔成功」判定，狀態顯示「已寫入、未確認」。

FortiGate SSL VPN 維持支援（FortiOS 7.4 仍大量使用）；Connector 先讀版本與 `vpn.ssl settings`，裝置上沒有 SSL VPN 時就不列出 sslvpn 服務。

## Workflow C：重新簽發時的處理步驟

重新簽發（到期換證，或像 TWCA 2026 換中繼這種整批更換）以「換證任務」管理，從找出待換憑證到確認全部端點已換完，都在同一個任務裡追蹤進度。

1. **建立換證任務**：依簽發者、舊中繼憑證指紋、到期區間或標籤篩出待換憑證；設定期限與負責人。
2. **決定金鑰策略**：沿用原私鑰，或由系統產生新私鑰 + CSR（建議每次換新私鑰）。
3. **送 CA 簽發**：下載 CSR 送 CA（本期人工）；任務狀態顯示「待 CA 簽回」。
4. **上傳新憑證**：系統自動配對 CSR 私鑰；依 AIA 補齊新中繼鏈；建立新版本。
5. **檔案檢測**：自動以檢測引擎跑一次（鍵對、鏈完整、各平台信任、SAN 涵蓋舊版所有名稱），不通過不得推送。
6. **排程推送**：依 Site 維護時段；先推一個「先行目標」，成功後再推其餘。
7. **推送 + 確認 + 回滾**：走 Workflow B；失敗的目標自動開事件並附原因。
8. **全面複掃**：對任務內所有端點（含未納管但已登錄的監測端點）跑檢測，確認已無舊中繼或舊憑證。
9. **結案**：任務進度 100% 後關閉；舊版本標為「已引退」；設備上的舊物件依 Cleanup 規則刪除；必要時向 CA 申請廢止舊憑證。

任務頁顯示：總綁定數、已換上、未確認、失敗、未開始，以及每個 Site 的進度。

## Dashboard

Dashboard 的狀態以「實測」為準：定期掃描連到每個綁定的確認位址，比對實際送出的憑證與平台認定的最新版，而不是只信自己的推送紀錄。

**上方指標列（可切換全部 Site 或單一 Site）**

- 憑證總數、綁定總數
- 已過期、≤ 7 天、≤ 30 天到期
- 飄移（實測憑證 ≠ 應有版本）、推送失敗、回滾失敗、未確認
- 未處理事件數

**Site 總表**：每列一個 Site，欄位為憑證數、最近到期日、各狀態張數、進行中的換證任務進度。

**憑證狀態表**：每列一個綁定（Site · 目標 · 服務 · 憑證），顯示應有版本、實測版本、到期日、最後推送結果、最後掃描時間。狀態定義：

| 狀態 | 條件 |
| --- | --- |
| 正常 | 實測 = 最新版，鏈完整，剩餘天數 > 門檻 |
| 即將到期 | 剩餘天數 ≤ 門檻（全域預設 30 天，可依 Site / 憑證覆寫） |
| 已過期 | 實測憑證已過期 |
| 待推送 | 有新版本，尚未推送 |
| 飄移 | 實測憑證不是應有版本（可能有人直接改了設備） |
| 鏈不完整 | 缺中繼、順序錯誤或帶錯交互憑證 |
| 推送失敗 / 回滾失敗 | 最後一次推送工作的結果 |
| 未確認 | 確認位址連不到或未填 |

**圖表**：未來 12 個月到期分布（依 Site 堆疊）、簽發者分布、近 30 天推送結果。另有「最近工作」與「未處理事件」兩個清單。

## 通知與追蹤

每個需要人處理的事件都開成一筆 incident，有處理人與狀態；通知只是把 incident 送出去，同一綁定的同類事件合併不重複洗版。

| 事件 | 嚴重度 | 自動解除條件 |
| --- | --- | --- |
| 即將到期（依門檻，如 30 / 14 / 7 / 1 天各一次） | 警告 → 嚴重 | 新版本已換上且實測確認 |
| 已過期 | 嚴重 | 同上 |
| 推送成功 | 資訊 | — |
| 推送失敗（已回滾） | 警告 | 下次推送成功 |
| 回滾失敗 | 緊急 | 人工標示已解決 |
| 未確認 | 警告 | 後續掃描確認為最新版 |
| 飄移（實測 ≠ 應有版本） | 嚴重 | 實測恢復為應有版本 |
| 鏈不完整 | 警告 | 實測鏈完整 |
| Connector 認證失敗（帳密過期、token 失效） | 警告 | 下次連線成功 |
| 信任庫更新後有憑證變成不受信任 | 嚴重 | 重新檢測通過 |
| 換證任務接近期限仍未完成 | 警告 | 任務結案 |

- **管道**：本期為站內、Email、LINE Messaging API（官方帳號，注意每月推播則數上限）、Telegram Bot；Teams、Slack、Webhook、Syslog 保留介面，後期再做
- **規則**：事件類型 × 嚴重度 × Site → 管道與收件人；每個 Site 可設定自己的聯絡人（客戶窗口）
- **升級**：嚴重以上的 incident 在設定時間內未被「確認」，改通知下一層負責人
- **摘要**：每日 / 每週摘要信，列出未處理事件與 30 天內到期清單
- **追蹤**：incident 狀態為開啟 → 已確認 → 已解決，可指派、留言、連結到對應推送工作；保留完整時間軸供事後報告

## 憑證檢測

檢測與推送確認共用同一個 TLS Probe 與規則引擎，所以「檢測頁看到的」就是「推送後驗證的」。結果頁版面沿用附圖（TWCA SSL 憑證檢測）的結構。

**輸入**

- 線上站台：`domain`、`domain:port`、`domain@ip`（指定連線 IP、仍用網域做 SNI）；萬用字元 `*.example.com.tw` 會檢查常見子網域（www、mail、vpn…，清單可設定）；可批次貼多個網域
- 憑證檔：上傳或貼上 PEM / DER / P7B / PFX（密碼只用於開檔），可一併附私鑰檢查是否成對
- 從憑證庫直接檢測某版本，或從 Dashboard 一鍵檢測某綁定

**檢測流程（線上）**

1. DNS 解析（A/AAAA），對每個 IP 各連一次，抓出「負載均衡後面有一台沒換到」的情況
2. TLS 握手取得伺服器「實際送出」的所有憑證（依順序）、協商的 TLS 版本；另探測支援的 TLS 1.0–1.3
3. 依簽發關係算出「應有順序」，缺的中繼用 AIA 補上並標為「伺服器未送出」
4. 對每個信任庫（Windows / Android、Chrome、iPhone / iPad / Mac，另可加 Mozilla、Java）各自建鏈驗證；交互憑證導致各平台走不同路徑時一併顯示
5. 逐張套用規則（下表），產生「判斷」欄與問題清單
6. 推測伺服器類型，給對應的處理步驟；若該端點已是平台的綁定，直接提供「重新推送」按鈕

**判斷規則**

| 規則 | 結果等級 |
| --- | --- |
| 主機名稱符合 SAN（含萬用字元規則） | 錯誤 |
| 已過期 / 尚未生效 / 即將到期 | 錯誤 / 錯誤 / 警告 |
| 每一層簽章可由下一層驗證 | 錯誤 |
| 中繼憑證缺漏（伺服器未送出） | 錯誤 |
| 順序錯誤（「目前 → 應在」不同） | 警告 |
| 送出不屬於此鏈的多餘憑證 | 警告 |
| 送出自簽根憑證 | 資訊（不影響） |
| 各平台信任庫的驗證結果 | 各平台分別顯示正常 / 失敗 |
| 金鑰長度、簽章演算法（SHA-1、RSA < 2048） | 錯誤 |
| 廢止狀態（OCSP，備援 CRL） | 錯誤 |
| 私鑰與憑證成對（檔案檢測時） | 錯誤 |
| 「本次更換政策」：是否已使用指定的新中繼（例如 TWCA 2026 SubCA）、發行日晚於指定日期 | 未完成 / 已完成 |

「本次更換政策」是可設定的規則集，由管理員定義「新中繼指紋」與「應有鏈」，對應附圖最上方「已完成本次憑證更換，憑證鏈正確」的結論。

**結果頁版面（依附圖）**

1. **結論橫幅**：綠 / 黃 / 紅三色；`host:port(IP)`、TLS 版本、檢測時間；各平台徽章（Windows、Android ✓、Chrome ✓、iPhone、iPad、Mac ✓）
2. **伺服器類型（推測）**：依 HTTP `Server` 標頭、管理頁特徵（FortiGate 登入頁、GlobalProtect、PVE…）推測；無法判斷時顯示「無法判斷」及通用處理步驟
3. **伺服器實際送出的憑證表**：欄位「目前 → 應在」「判斷」「主體」「簽發者」「發行」「到期」「序號」
4. **憑證鏈圖**：第 1 層網站憑證在最上面，每層標示類型（網站憑證、中繼 SubCA、交互憑證、根憑證）與判斷；「查看憑證資訊」展開顯示 SAN、指紋、金鑰、擴充欄位、PEM
5. **問題與建議**：逐項列出錯誤 / 警告與修正方式；可下載正確順序的 fullchain
6. **匯出**：PDF / JSON 報告，可留作客戶交付佐證

**部署模式**：不對外公開，登入後才能使用，可檢測私有位址。客戶帳號只能檢測自己 Site 登錄的網域與位址；所有帳號都擋平台本機與雲端 metadata 位址，避免被拿來探測內網。

## 安全與稽核

私鑰離開平台只有兩種情況：管理員下載、推送到目標；兩者都寫入稽核。

- **角色（依客戶 / Site 指派）**：系統管理員（跨客戶）、客戶管理員、Site 管理員、操作員（可推送、不可下載私鑰）、唯讀、稽核員（只看稽核紀錄）；客戶帳號只看得到自己客戶底下的 Site，所有查詢都在後端以客戶過濾，不只是畫面隱藏
- **登入**：本機帳號（argon2id）+ TOTP；可接 LDAP / AD 或 SAML；下載私鑰、檢視設備帳密類敏感動作需重新驗證 TOTP
- **私鑰**：AES-256-GCM 信封加密，主金鑰不放資料庫；PFX 密碼不儲存；推送 Palo Alto 等需加密傳送時使用一次性隨機密碼
- **設備帳密**：加密儲存、只能寫入不能讀回；建議每台設備用最小權限專用帳號並限制來源 IP（trusted host）
- **對外連線**：連設備預設驗證管理介面憑證或釘住指紋（自簽時首次確認後釘住）；SSH 記住主機金鑰，變更即拒絕；檢測功能有 SSRF 防護
- **稽核事件**：登入、建立/更新憑證、含私鑰下載（含理由）、推送與回滾、目標與帳密變更、權限變更、政策變更；稽核不含私鑰與密碼；以前一筆雜湊串連防竊改，可轉送 Syslog
- **備份**：資料庫備份與主金鑰分開保管；提供還原演練步驟

### 帳號信任 IP

每個帳號有自己的信任 IP 清單，只有從清單內的來源才能登入，做法類似 FortiGate 管理員的 trusted host。

- **筆數**：每個帳號最多 10 筆（上限可在系統設定調整）；每筆可以是單一 IP 或網段（IPv4 / IPv6 CIDR），可加備註
- **清單為空**：不限制來源；系統設定可要求「系統管理員帳號必須設定信任 IP」
- **檢查時機**：登入時先檢查來源，不符就拒絕（畫面只顯示「登入失敗」，不透露原因）；已登入的工作階段每次請求也檢查，來源不符就登出；API token 同樣套用所屬帳號的清單
- **來源 IP 判定**：只採用 nginx 傳入的真實來源；api 只信任來自 crx\_ingress 上 nginx 的轉發標頭，其他來源帶的一律忽略，避免偽造。管理畫面經 Cloudflare 時（模式 B、C），nginx 改讀 CF-Connecting-IP，且只在連線來自 Cloudflare IP 範圍時採信
- **誰可以設定**：系統管理員可改所有帳號；客戶管理員可改自己客戶底下的帳號；一般使用者可查看自己的清單，可否自行修改為可勾選的權限
- **防止鎖住自己**：修改自己的清單時，若新清單不含目前連線的 IP，要求再次確認；主機上另有救援指令 `crx user trusted-ip reset <帳號>`（需 SSH 登入 appliance）
- **稽核與通知**：信任 IP 的新增 / 修改 / 刪除、因來源不符被拒的登入都寫入稽核 Log；同一帳號短時間內多次被拒會開事件通知
- **備份**：隨設定備份一起備份與還原

### 外部身分登入（SAML / OIDC）

除了本機帳號密碼，支援客戶用自己的身分系統登入：**SAML 2.0**（Entra ID、Google Workspace、IDExpert 等）與 **OIDC**（Google 帳號、Entra ID、Okta 等）。Google 登入以通用 OIDC 實作，不寫死單一廠商。

| 項目 | 規則 |
| --- | --- |
| IdP 設定層級 | 每個客戶（tenant）各自設定 IdP，可設多個；另有一組系統層級 IdP 給內部人員 |
| 帳號對應 | 以 IdP 回傳的唯一識別（SAML NameID / OIDC sub）綁定帳號，email 只用於首次比對；email 網域必須屬於該客戶登記的網域，避免 A 客戶的身分登入到 B 客戶 |
| 帳號建立 | 預設由管理員先建帳號，使用者首次 SSO 登入時綁定；可依客戶開啟「首次登入自動建立」，預設角色為唯讀 |
| MFA | SSO 帳號沿用 IdP 的 MFA；可依客戶設定是否再要求本機 TOTP |
| 信任 IP | SSO 登入回來後一樣檢查帳號信任 IP，不符就拒絕 |
| 緊急帳號 | 系統管理員永遠保留本機登入（密碼 + TOTP），不可關閉；IdP 故障時用它登入 |
| 離線 appliance | SAML 只需使用者瀏覽器連得到 IdP，平台不必連外；OIDC 需要平台主機連到 IdP 的 token 端點（Google 需連網），離線設備只能用 SAML 或本機登入 |
| 停用 | IdP 端停用後下次登入即失敗；平台端停用優先，已登入的工作階段依逾時結束 |
| 稽核 | SSO 登入成功與失敗都寫稽核，記錄 IdP 名稱、識別值與失敗原因 |

實作注意：

- SAML 要驗證回應簽章、Audience、Destination、時間範圍與 InResponseTo，並防止重放；需要 xmlsec 系統套件，裝在 api 映像內
- SAML SP 簽章憑證與 IdP 憑證的到期日，也納入平台自己的到期通知
- OIDC 使用 Authorization Code + PKCE，驗證 state、nonce 與 ID Token 簽章；client secret 以 vault 加密保存
- 回呼網址以管理入口的對外網址為準（經 Cloudflare 時用對外網域）
- 登入流程做成可擴充的 provider 介面（local / saml / oidc，日後可加 LDAP）

## 系統維運：部署、一鍵更新、備份與稽核 Log

維運功能都集中在一個主機端指令 `crx`（更新、備份、還原、健康檢查），WebUI 只顯示狀態與觸發備份；每一個維運動作都寫入稽核 Log。

### 部署方式：Appliance VM + Docker

系統以我們打包的 VM 映像交付（OVA / qcow2），內含精簡的 Ubuntu 26.04 LTS、Docker 與平台；客戶只提供虛擬化資源與網路，不碰作業系統。公司內部多租戶版用同一個映像。VM 內仍以 Docker 執行平台，理由如下：

| 好處 | 說明 |
| --- | --- |
| 一個版本號就是整個系統 | 程式、Python 套件、PostgreSQL、nginx、OpenSSL 一起打包、一起測試；更新就是換整組映像 |
| 退回容易 | 舊映像留在機器上，失敗直接換回；原生安裝要退回系統套件與 Python 環境很難乾淨 |
| 作業系統與應用分開 | 作業系統只需安全修補；Ubuntu 換大版本時，Python 與 PostgreSQL 版本不會跟著變 |
| 開發與正式一致 | 開發 VM、測試、客戶 appliance 跑同一份映像，問題可重現 |
| 離線更新單一檔案 | 一個更新包涵蓋所有元件 |

代價：除錯多一層（要看容器 log，已由 `crx logs` 包起來）；PostgreSQL 主版本升級仍需資料轉移，由 `crx` 處理；因為 appliance 由我們控制，作業系統安全修補也由我們負責。

### 容器與 Docker 網路

Appliance 內共 6 個常駐容器，另有 1 個更新時才執行的一次性容器；前端編譯後放在 nginx 映像內。

| 容器 | 內容 | 所在網路 | 對外開埠 |
| --- | --- | --- | --- |
| nginx | HTTPS、前端、轉發 API | crx\_ingress | 443（80 轉 443） |
| api | FastAPI，WebUI 與 REST API | crx\_ingress、crx\_internal | 不開 |
| worker | 推送、確認、檢測、通知 | crx\_internal、crx\_egress | 不開 |
| scheduler | 排程（只有一份，避免重複執行） | crx\_internal | 不開 |
| postgres | 資料庫（`postgres:18`，資料在獨立 volume） | crx\_internal | 不開 |
| valkey | 佇列與鎖 | crx\_internal | 不開 |
| migrate（一次性） | 更新時執行資料庫遷移後結束 | crx\_internal | 不開 |

**Docker 網路**：預設使用 `10.77.77.0/24`，可在 UI 修改。固定網段是為了避開 Docker 自動分配的 172.17–172.31 與 192.168 網段，防止和客戶設備管理網段衝突、導致推送連不到。不使用 169.254.0.0/16（link-local，且與雲端 metadata 位址及 SSRF 防護衝突）。

| 用途 | 預設網段 | 說明 |
| --- | --- | --- |
| docker0 | 10.77.77.0/27 | Docker 預設橋接網路（不使用但會存在） |
| crx\_ingress | 10.77.77.32/27 | 使用者連入 |
| crx\_internal | 10.77.77.64/27 | 設為 internal，無法對外；資料庫與佇列只在這裡 |
| crx\_egress | 10.77.77.96/27 | 只有 worker 能連出，經 NAT 後來源為 appliance IP |
| 保留 | 10.77.77.128/25 | 日後擴充 |

**crx-docker**：跑在主機上的系統服務（不在容器內），是唯一能碰 Docker 的元件。api 不掛 docker.sock，而是透過一個本機通道（含驗證）向 crx-docker 讀取狀態、執行白名單動作。白名單只有：啟動 / 停止 / 重啟 CertRoboX 自己的容器、讀取日誌、套用網路設定；不開放建立 / 刪除容器、進入容器執行指令、拉取映像。`crx` 指令也是透過它操作。

**系統狀態頁（類似 Portainer，但不外掛 Portainer）**

- 容器：狀態、健康檢查、啟動時間、重啟次數、映像版本、CPU 與記憶體
- 網路：各網路的網段、閘道、每個容器的 IP；以及 Docker 網段與所有推送目標 IP 的衝突檢查
- 日誌：各容器最近的錯誤（密碼與 token 遮蔽）
- 磁碟：資料庫與備份佔用空間、主機剩餘空間

| 權限 | 系統管理員 | 客戶帳號 |
| --- | --- | --- |
| 查看容器狀態與健康 | 有 | 可勾選開啟 |
| 查看 Docker 網路 | 有 | 可勾選開啟 |
| 查看容器日誌 | 有 | 多租戶共用平台不開放（可能含其他客戶資料）；單租戶 appliance 可勾選開啟 |
| 啟動 / 停止 / 重啟容器、修改網路 | 有 | 不開放 |

系統管理員執行容器動作前需填寫原因並確認；重啟 worker 或 postgres 前先顯示進行中的推送工作，重啟 api 或 nginx 時提醒畫面會短暫中斷。所有動作與結果寫入稽核 Log。管理員帳號支援 TOTP 登入（可設為強制）。

**修改 Docker 網路（套用後限時確認，否則自動還原）**

改網段需要重建所有容器，docker0 變更還要重啟 Docker，期間 UI 會中斷。做法跟 FortiGate 的限時確認相同：

1. 在 UI 輸入新的 /24，預覽切分結果
2. 自動檢查：必須是私有網段，且不與主機路由、已登錄的推送目標、目前網段衝突
3. 選擇立即套用或排到維護時段，填寫原因
4. 自動備份 → 暫停排程 → 等推送工作結束 → crx-docker 套用並重建容器
5. 系統回來後，管理員需在設定時間內（預設 10 分鐘）登入按「確認」；逾時未確認，crx-docker 自動換回原網段並再做健康檢查
6. 每一步寫入稽核 Log；UI 連不上時可在主機用 `crx network` 指令修改或還原

### 一鍵更新

一個指令完成更新：線上環境 `crx update`，離線環境 `crx update --bundle certrobox-<版本>.tar`。任一步失敗就自動退回更新前狀態。

1. **檢查**：磁碟空間、資料庫健康、目前版本可否直接升到目標版本
2. **驗證更新包**：檢查簽章與雜湊，防止被竊改
3. **暫停作業**：停止排程，等待進行中的推送工作結束（不中斷推送）
4. **自動備份**：做一份完整備份（見下段）
5. **更換映像**並執行資料庫遷移
6. **健康檢查**：API、worker、資料庫、佇列，以及一次對自己的 TLS 檢測
7. **成功**：恢復排程，紀錄新版本；**失敗**：換回舊映像，若已執行資料庫遷移則從第 4 步的備份還原，再做一次健康檢查

WebUI 顯示目前版本與是否有新版（含更新說明），並列出要執行的指令；第一版不從 WebUI 直接觸發更新，因為容器內的程式不該有更換自己的權限。因為 appliance 由我們控制，作業系統安全修補與 Docker 更新也納入 `crx update` 範圍。

### 備份

分成三種，各自可以單獨備份與還原：

| 備份種類 | 內容 | 用途 |
| --- | --- | --- |
| 設定備份 | 客戶 / Site、推送目標與綁定、通知規則、使用者與角色、更換政策、系統設定；設備帳密以密文存放 | 還原設定、搬到新主機、交接客戶 |
| 憑證備份 | 所有憑證及其各版本、中繼鏈、私鑰；整包以另設的備份密碼加密 | 平台故障時仍能取回憑證；可依客戶或 Site 匯出 |
| 完整備份 | 資料庫全部（含稽核 Log）+ 設定檔 | 災難還原、更新前自動備份 |

- **排程**：每日自動完整備份，保留份數可設定；設定與憑證備份可另設頻率
- **存放位置**：本機之外至少一處，支援 SFTP、NFS / SMB、S3 相容儲存
- **加密**：所有備份檔一律加密；主金鑰預設不放在備份檔內，由管理員另外保管（可印成紙本或存入密碼管理系統）
- **驗證**：每次備份後自動檢查可讀取；提供 `crx restore --verify` 在測試環境演練還原
- **通知**：備份失敗、連續未備份都開事件通知
- **權限**：只有系統管理員能下載憑證備份；客戶管理員只能匯出自己客戶的憑證，且每次都寫入稽核

### 稽核與作業 Log

所有動作不論成功或失敗都留紀錄，分兩層：**稽核 Log** 記「誰做了什麼」，**作業 Log** 記「推送等工作的每一步」，兩者以同一個追蹤編號串起來。

| 類別 | 記錄的動作 |
| --- | --- |
| 登入與帳號 | 登入成功 / 失敗、登出、TOTP 驗證、帳號鎖定、密碼變更、角色與權限變更 |
| 設定變更 | 客戶、Site、推送目標、綁定、通知規則、更換政策、系統設定的新增 / 修改 / 刪除，含修改前後差異（密碼類欄位遮蔽） |
| 憑證操作 | 匯入、自簽、產生 CSR、下載（含私鑰者附理由）、刪除、引退 |
| 推送作業 | 觸發（手動 / 自動 / 換證任務）、每一步的開始與結果、前後指紋、回滾、最終結果與失敗原因 |
| 檢測 | 誰檢測了哪個端點或檔案、結果 |
| 系統作業 | 排程執行、飄移掃描、信任庫更新、備份與還原、更新與退回、通知送出成功 / 失敗 |

- **每筆欄位**：時間、客戶、Site、執行者（使用者或「系統」）、來源 IP、動作、對象、結果（成功 / 失敗）、原因、追蹤編號
- **防竊改**：只增不改，每筆帶前一筆雜湊；提供串連驗證指令
- **不記敏感資料**：任何 Log 不含私鑰、密碼、token
- **查詢與匯出**：WebUI 依時間、客戶、使用者、動作、結果篩選，可匯出 CSV；客戶只看得到自己的紀錄
- **外送**：同步以 Syslog（可選 CEF 格式）送到 FortiAnalyzer 或 SIEM
- **保存期限**：可設定，預設至少 1 年；清除舊紀錄前先匯出歸檔

### 流程設計：不採用 n8n / Airflow

推送流程是固定的狀態機（確認 → 上傳 → 綁定 → 確認 → 回滾），需要的是可靠、不重複執行、同一台設備不並行推送，而不是讓使用者自由拖拉流程。通用流程引擎會增加大量元件與維運負擔，而且有授權風險：

| 方案 | 問題 |
| --- | --- |
| n8n | [Sustainable Use License](https://www.activepieces.com/blog/n8n-license-fair-code-community-enterprise-2026) 只允許內部使用，嵌入要賣給客戶的產品需另購商業授權 |
| Airflow | 設計給批次資料處理，需要額外的排程器、Web 服務與資料庫，對單台 VM 的客戶安裝過重 |

本平台改為內建三個輕量的「流程」概念，涵蓋實際需要的彈性：

- **推送計畫**：一張憑證的多個綁定可設順序與分批（例如先 FortiGate、等 10 分鐘、再 FortiWeb），前一批失敗就停止
- **關卡**：維護時段、人工核准（可選）
- **前後掛勾**：推送前後呼叫 Webhook 或在目標主機執行指令（如通知客戶系統、重啟服務）

客戶若已有 n8n 等自動化工具，透過平台的 REST API 與事件 Webhook 串接即可（例如 n8n 收到「即將到期」事件後開工單），平台本身不內嵌。

## 分期開發

先做不碰設備的部分（保管 + 檢測），再依風險由低到高接設備。每個 Connector 都要先在測試機跑過「成功、強制失敗觸發回滾、推送前不可達」三種情境才上線。

| 階段 | 範圍 | 驗收條件 |
| --- | --- | --- |
| P1 基礎 + 檢測 | 客戶 / Site / RBAC / 登入（多租戶與單租戶模式）、帳號信任 IP、外部身分登入（SAML / OIDC）、憑證庫（匯入、自簽、CSR、下載、稽核）、TLS Probe、檢測頁（線上 + 檔案）、信任庫管理 | 以 gis.moa.gov.tw 等實例檢測結果與 TWCA 工具一致 |
| P2 推送框架 + 低風險目標 | Job 狀態機、確認與回滾（以 crx-agent 實作，模式 A 內建）、Ubuntu、AlmaLinux、Proxmox VE、FortiGate management | 三種情境皆通過 |
| P3 業務服務目標 | FortiGate SSL VPN / captive portal、Palo Alto、FortiWeb、FortiADC；模式 B 客戶端 crx-agent（註冊、WebSocket + HTTPS 備援、自我更新、客戶公網 IP 限制） | 同上，加 Palo Alto partial commit / revert |
| P4 其餘目標 | FortiAnalyzer、FortiClient EMS、Aruba MM & MD、ClearPass | 同上，加 EMS HA、MM/MD 層級選擇與 ClearPass 叢集節點驗證 |
| P5 營運功能 | Dashboard 完整版、飄移掃描、換證任務與推送計畫、通知升級與摘要、報告匯出、一鍵更新、備份排程與外部儲存、Syslog 外送 | 一次完整換證演練；一次更新失敗自動退回演練；一次從備份還原到新主機 |
| 後期 | 主機型 Agent（裝在 Linux / Windows 主機上自行拉取憑證，與 crx-agent 不同）、ACME、更多設備（FortiAuthenticator…）、其他通知管道、模式 C（公司端 crx-agent 含客戶 VPN）、WireGuard / Headscale 選配連線 | — |

## 決策紀錄與待確認事項

Nov 5, 2026 確認的決策如下，影響已同步到各章節。

| 議題 | 決定 | 對設計的影響 |
| --- | --- | --- |
| 部署型態 | 單台 VM；公司內部一台統一服務多客戶，也支援每個客戶各裝一套 | 同一套程式碼兩種模式：多租戶（公司內部）與單租戶（客戶自建）；不做 HA，但要有備份與還原演練 |
| Site 模型 | Site 同時支援「客戶」與「機房」；客戶可自行登入，只看自己的 Site | 改為兩層：客戶（Tenant）→ Site（機房 / 地點 / 單位）。客戶是資料與權限的隔離邊界，Site 是管理與維護時段的單位；單租戶模式就是只有一個客戶 |
| 檢測是否對外 | 不對外公開 | 登入後才能用；客戶帳號只能檢測自己 Site 登錄的網域與位址 |
| Palo Alto | 單機與 Panorama 管理都要支援 | Connector 分兩種模式；Panorama 模式推到 Template，再 push 到裝置，逐台確認 |
| FortiGate SSL VPN | 要支援（手上仍有大量 FortiOS 7.4 在用 SSL VPN） | 維持 sslvpn 服務；Connector 先讀版本與設定，未啟用時不列出 |
| FortiClient EMS | 後續再討論 | 維持在 P4，接入方式未定 |
| Aruba MM / MD | 先讀 config，再選要套用的層級 | Connector 先讀設定階層，UI 讓使用者選匯入與套用層級，推送前列出受影響的 MD |
| ClearPass | 納入本期 | 新增 ClearPass Connector（HTTPS 與 RADIUS 憑證），放在 P4 |
| 通知管道 | Email、LINE、Telegram | 本期只實作這三種；LINE Notify 已停止服務，改用 LINE Messaging API（官方帳號） |
| jt-ipam 程式碼 | 確認為 AGPL-3.0-or-later | 見下方「jt-ipam 授權」 |
| 交付形式 | 系統全部由我們打包、控制 | 以 appliance VM（Ubuntu 26.04 + Docker）交付；作業系統修補納入 crx update |
| Docker 管理 | 不裝 Portainer，自建系統狀態頁；系統管理員可重啟容器，客戶帳號依權限可看狀態 | 新增主機端 crx-docker；api 不掛 docker.sock；容器動作填原因、寫稽核，不需再驗 TOTP |
| Docker 網路 | 預設 10.77.77.0/24，可在 UI 修改 | 切成三個網路（ingress / internal / egress）；修改採套用後限時確認、逾時自動還原 |
| 帳號信任 IP | 每個帳號各自設定，上限 10 組 | 登入與每次請求都檢查來源；空清單不限制；主機有救援指令；見「安全與稽核」 |
| 部署模式 | 保留全合一 appliance，另加中控台 + 派送代理 | 三種模式 A / B / C 共用程式碼；推送與確認從第一版起就以 crx-agent 實作 |
| 代理連線入口 | 直連中控台，依客戶公網 IP 限制 | 管理畫面經 Cloudflare；代理入口 DNS only + mTLS；防火牆與程式兩層 IP 限制 |
| 代理連線方式 | WebSocket 為主、HTTPS 定時詢問為備援；虛擬網路也要能支援 | 連線層可替換；第一版做 WebSocket + HTTPS 備援，WireGuard / Headscale 列為後期選配 |
| 外部身分登入 | 支援 SAML 與 OIDC（含 Google 帳號） | 客戶層級 IdP、email 網域綁定、預設不自動建帳號、系統管理員保留本機登入；本機登入與管理畫面完成後實作；見「外部身分登入」 |

**仍待確認**

- [ ] FortiClient EMS：Windows 或 Linux 版，以及 7.4.7 有沒有更換伺服器憑證的 API
- [ ] jt-ipam：選擇下方哪一種做法

### jt-ipam 授權

jt-ipam 的 README 標示為 AGPL-3.0-or-later，另寫「Commercial support: contact Jason Tools」，沒有提到商業或雙授權。AGPL 允許商用、也允許改寫，但改寫後的版本要提供原始碼。用在本專案的兩種部署模式都會觸發這個義務：

| 情境 | 是否需提供原始碼 | 依據 |
| --- | --- | --- |
| 只給公司員工內部使用 | 一般認為不觸發 | 組織內部複製與執行不算散布 |
| 公司內部一台、客戶登入使用（改寫版） | 是：要在介面上顯著提供修改後完整原始碼的免費下載 | 第 13 條（遠端網路互動） |
| 在客戶環境各裝一套 | 是：交付即散布，需附對應原始碼，客戶取得 AGPL 授權且可再散布 | 第 6 條（散布） |

另外，整個衍生作品（包括新寫的 Connector）都要以 AGPL 釋出，不能閉源。可選的做法：

1. **Fork 並開源**：改寫 jt-ipam，整個平台以 AGPL 釋出，靠導入與維運服務收費。
2. **只參考設計、自行實作**：功能觀念不受著作權保護，但不複製其程式碼，可自訂授權。本文件的架構就是以此為前提。
3. **洽詢作者**：詢問 Jason Tools 是否提供商業授權例外。

以上為條款解讀，不是法律意見；若決定採用做法 1，建議先請法務確認。條款說明參考 [Reading AGPL](https://writing.kemitchell.com/2021/01/24/Reading-AGPL)、[opensource.com：AGPLv3 原始碼提供](https://opensource.com/article/17/1/providing-corresponding-source-agplv3-license)。

參考：[jt-ipam 憑證派送功能說明](https://blog.jason.tools/2026/11/jt-ipam-cert-deploy.html)、[jt-ipam GitHub](https://github.com/jasoncheng7115/jt-ipam)、[TWCA SSL 憑證檢測](https://twiddemo.twca.com.tw/ssl-check/)
