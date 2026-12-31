# FortiWeb Connector

程式：`backend/app/connectors/fortiweb.py`（M5 WP-2）。設計與決定見 `docs/decisions.md`「M5 WP-2：FortiWeb Connector」（W2-a～W2-k）、「M5 WP-2b：FortiWeb 讀取設備與移除」（W2b-a～W2b-c）與「M5 WP-2i：FortiWeb ADOM」（A-1～A-6）。

> **實機驗證狀態：讀取路徑已驗證；policy／SNI 庫與管理介面憑證庫的匯入經實驗室寫入測試確認（2026-12-18；管理介面庫用 GUI 的上傳方式）。** 2026-12-16～17 在實驗室 FortiWeb 7.6.11（FortiWeb-7611）與 8.0.8（FortiWeb-808）跑唯讀診斷（只有 GET，`fwb-lab-diag.py` v1～v5，使用者 `crx`），確認了下方「讀取」的路徑與欄位。寫入路徑依 Fortinet 的設定 API 規格（Swagger，`/api/v2.0/cmdb`，FortiWeb 7.6.0 與 8.0.0 的 system／waf／wad，專案負責人 2026-12-17 提供），`pytest -m lab tests/test_fortiweb_lab.py` 還沒在實機跑過。自動測試用程式內的模擬 FortiWeb（`backend/tests/fortiweb_fake.py`），依診斷結果撰寫。實機錄製的 fixtures 之後另開 PR（見「實驗室測試」）。

## 範圍

- 一個目標＝一台 FortiWeb（只驗證反向代理模式；W2-h）。ADOM：`server_policy`、`sni` 可以指定 ADOM（M5 WP-2i，依文件實作、**未實機驗證**），見下方「ADOM」；沒有指定時與 WP-2 相同，一律 `root`。
- 三種服務（W2-b、W2-j）：

| 服務 | 換的是 | 參數（綁定的 scope） | 從設備移除 |
| --- | --- | --- | --- |
| `management` | 管理介面（GUI 與 REST API）的憑證，`config system global` 的 `https-certificate` | 無（`management_service`，推送會改變釘選的指紋） | 可以：換回出廠 `defaulthttpscert` |
| `server_policy` | 一條 server policy 的 HTTPS 憑證 | `policy`：policy 名稱；`adom`：選填，ADOM 名稱（WP-2i） | 只在設備上沒有任何地方使用這張憑證時刪除（沒有出廠憑證可綁回；W2b-b，修訂 W2-f） |
| `sni` | SNI 設定中一個網域的憑證 | `sni`：SNI 設定名稱；`domain`：成員的網域（完全相同，含正規表示式寫法）；`adom`：選填（WP-2i） | 同上（W2b-b） |

- 讀取設備（M5 WP-2b，W2b-a）：`inventory()` 列出 server policy、SNI 成員（含使用該 SNI 設定的 policy）與 policy 庫的憑證，供新增綁定時從下拉清單選擇，見下方「讀取設備的 Server Policy 與 SNI」。

- HA 叢集：只做保護，見下方「HA」。
- 不含：Let's Encrypt 憑證（`certificate-type enable` 的 policy／成員回 `device_unsupported`）、多憑證（`multi-certificate` 或 `multi-local-cert` 開啟時回 `device_unsupported`）、沒開 SSL 的 policy（`device_unsupported`）、憑證群組（`certificate-group`）。

## 目標設定

| 欄位 | 值 |
| --- | --- |
| 種類 | `fortiweb` |
| 主機 | FortiWeb 的 DNS 名稱或 IP（SNI 與 Host 用這個） |
| IP | 管理位址（建議填，agent 只連這個位址） |
| 埠 | HTTPS 管理埠（預設 443） |
| 參數 | `adoms`：選填，開了 ADOM 時「從設備讀取」要讀的 ADOM（逗號分隔，`root` 以外最多 16 個；WP-2i）。照填的內容保存，只去掉重複與空白；`root` 一律先讀（WP-2j）。預設 `root`：表單先填好，沒填或清空時存成 `root`（WP-2k）。沒開 ADOM 時維持 `root` |
| 帳密 | `username`、`password`：專用管理員帳號（密碼只能寫入，不會顯示） |
| 綁定 | 依上表選服務與參數；`server_policy`、`sni` 的 SSL Check 位址填服務位址（例如 `a.lab.example@172.16.0.162:443`） |

建好目標後先釘選管理介面的指紋（「讀取目前指紋」）。沒有釘選的目標，Connector 不會送出帳密（`device_trust_failed`）。

**注意：** 所有 FortiWeb VM 出廠的管理憑證都一樣（兩台實驗室 VM 的 SHA-256 都是 `B0:DB:FF:67:…:66:FF:5E`），釘選出廠憑證**無法分辨是哪一台設備**。建議先用 `management` 服務推一張自己的憑證，或在 FortiWeb 上換掉出廠憑證後再釘選。

**管理介面換了憑證（M5 WP-4t）：** 釘選過的目標，設備改出示別張憑證時，下一個工作會自動改釘新的指紋並繼續，寫稽核並顯示在通知鈴。能攔截中控台與設備之間連線的人因此可以冒充設備並收到管理員的帳密。降低風險的做法：管理員的 Trusted Host 只填中控台、管理網段獨立、用最小權限的管理員；收到「管理介面憑證已變更」而不是自己換的，立即檢查設備並更換密碼。

## 認證與帳密

FortiWeb REST API（`/api/v2.0`）沒有 API Token（W2-a）。每個請求帶 `Authorization: base64({"username": …, "password": …, "vdom": "root"})`（不是 `Basic`；綁定指定 ADOM 時 `vdom` 是那個 ADOM，見「ADOM」）。所以中控台保存的是**管理員密碼**，不是可單獨撤銷的 Token：

- 用專用管理員（例如 `crx`），不要用 `admin`；信任主機只填 crx-agent 連到 FortiWeb 的位址。
- 密碼只經 `app/vault` 加密保存，只送到已釘選的管理憑證；不寫 log、例外、稽核與結果。
- 換密碼後要更新目標的帳密。

管理員設定檔（例如 `crx-api`），診斷與 W2-j 決定的權限：

| 權限群組 | 權限 | 用途 |
| --- | --- | --- |
| 系統設定（`sysgrp`） | 讀寫 | 憑證庫、中繼 CA、群組、SNI、`system global` |
| Server Policy 設定（GUI 的群組名稱依版本不同） | 讀寫 | 讀寫 server policy 的憑證 |
| 管理員（`admingrp`） | 讀寫 | 管理介面憑證庫（`system admin-certificate`）。**風險：這個權限也能管理管理員帳號**，專案負責人 2026-12-17 接受（W2-j）。不用 `management` 服務時可以不給 |
| 其他 | none | |

權限不足時 FortiWeb 回 HTTP 421，Connector 對應 `device_rejected`（「permission denied or source not a trusted host」）。

## 使用的 API

狀態：**已驗證**＝唯讀診斷在 7.6.11 與 8.0.8 都看到；**寫入測試**＝實驗室寫入測試（`fwb-lab-write-probe.py` v1、v2，2026-12-18，兩台都只建立 `crx-probe-*` 測試物件、不綁定，結束時刪除）在 7.6.11 與 8.0.8 都成功；**規格**＝7.6.0 與 8.0.0 的設定 API 規格都有，待實驗室測試確認；**文件**＝Fortinet 技術文章，規格沒有列出（監控類 API 不在設定 API 規格內）。

### 讀取

| 呼叫 | 欄位 | 狀態 |
| --- | --- | --- |
| `GET cmdb/server-policy/policy` | `name`、`certificate`、`intermediate-certificate-group`、`ssl`、`multi-certificate`、`certificate-type`、`sni` | 已驗證 |
| `GET cmdb/system/certificate.sni`、`GET cmdb/system/certificate.sni/members?mkey={sni}` | `id`、`domain`、`domain-type`、`local-cert`、`inter-group`、`multi-local-cert`、`certificate-type` | 已驗證 |
| `GET cmdb/system/global` | `https-certificate`（出廠 `defaulthttpscert`）、`https-intermediate-certificate` | 已驗證 |
| `GET system/certificate.local` | `name`、`serialNumber`、`issuer`、`subject`；PEM 的 `certificate` **只有 8.0.8 有**（7.6.11 加 `mkey` 也沒有） | 已驗證 |
| `GET cmdb/system/certificate.local`、`GET cmdb/system/admin-certificate.local` | `name`、`comment`、`q_ref`（被參照次數） | 已驗證 |
| `GET system/certificate.intermediateca` | `name`（FortiWeb 自動命名 `Inter_Cert_<n>`）、`serialNumber`、`issuer`、`subject`，沒有 PEM | 已驗證 |
| `GET cmdb/system/certificate.intermediate-certificate-group`（及 `/members`） | 群組與成員 `name` | 已驗證 |
| `GET cmdb/system/admin-certificate.intermediate-ca`、`.../admin-certificate.intermediate-ca-group` | 清單（實驗室為空） | 已驗證（`admingrp` 讀寫後） |
| `GET system/status.hastatus` | `cfg_sync_state`（主機 `In sync`、次機 `Secondary`）；HA 保護用 | 文件 |

### 寫入

| 步驟 | 呼叫 | 狀態 |
| --- | --- | --- |
| `upload` 中繼（policy／SNI 庫） | `POST system/certificate.json_inter_ca` `{"name": "crx-ca-<SHA-256 前段>", "certificate": PEM}`（沒有 `data` 外層；名稱照我們給的）；同名已存在就跳過。已有同一張（例如手動匯入的 `Inter_Cert_1`，以 `system/certificate.intermediateca` 的序號＋主體比對）就直接用 | 寫入測試 |
| `upload` 憑證（policy／SNI 庫） | `POST system/certificate.local.json_cert` `{"name", "certificate", "private-key", "password"}`：私鑰以 PKCS#8、隨機一次性密碼 AES-256 加密，密碼放 `password`（放 `passwd` 會被拒） | 寫入測試 |
| `upload` 中繼（管理介面庫） | GUI 的上傳：`POST system/admin.inter_cert`，multipart，欄位 `type=localPC`、檔案 `uploadedFile`（PEM，檔名 `crx-ca-<SHA-256 前段>.crt`）。FortiWeb 自己命名為 `Inter_Cert_<n>`（不用檔名），上傳前後比對清單，新增的那一個名稱就是它；不是剛好一個就 `device_api_error`。這個庫不提供中繼的內容，無法判斷是否已有同一張，所以每次上傳都會新增（沿用同名物件時改用它群組裡的成員，不再上傳） | 寫入測試 |
| `upload` 憑證（管理介面庫） | GUI 的上傳：`POST system/admin.certlocal`，multipart，欄位 `type=PKCS12Certificate`、`password`，檔案 `certificateWithKeyFile`：憑證與私鑰組成 PFX（PKCS#12，AES-256，隨機一次性密碼），檔名 `<物件名稱>.pfx`；**物件名稱取自檔名**（去掉 `.pfx`） | 寫入測試 |
| `upload` 標記 | `PUT cmdb/system/{certificate.local｜admin-certificate.local}?mkey={名稱}` `{"data": {"comment": "Managed by CertRoboX"}}` | 寫入測試 |
| `upload` 群組 | 有中繼時建立群組 `<物件名稱>_chaincagrp` 並加入成員（M5 WP-2d：在 FortiWeb 的 CLI 設定中與憑證區分；物件名稱最長 35 字，群組最長 46 字，規格上限 63。重用 WP-2d 之前建立、與物件同名的群組）（`cmdb/system/certificate.intermediate-certificate-group` 或 `.../admin-certificate.intermediate-ca-group`，成員 `/members?mkey=`） | 寫入測試 |
| `upload` 失敗（管理介面庫） | 中繼上傳後、群組完成前任何一步失敗：刪除這次上傳的中繼（`DELETE cmdb/system/admin-certificate.intermediate-ca?mkey=`，盡力而為，失敗不另報錯） | 寫入測試（刪除） |
| `bind`／`rollback` | `PUT cmdb/server-policy/policy?mkey={policy}` `{"data": {"certificate", "intermediate-certificate-group"}}`；`PUT cmdb/system/certificate.sni/members?mkey={sni}&sub_mkey={id}` `{"data": {"local-cert", "inter-group"}}`；`PUT cmdb/system/global` `{"data": {"https-certificate", "https-intermediate-certificate"}}`。之後重新讀取，不是新物件就 `device_api_error`（「the device did not take the certificate」） | `system/global` 規格；server policy 與 SNI 成員是技術文章（server-policy 模組的規格沒有提供） |
| `commit` | — （設定即時生效） | |
| `cleanup` | `DELETE cmdb/system/{…local}?mkey={名稱}`，它的群組（`{名稱}_chaincagrp`，或 WP-2d 之前的同名群組）也刪；管理介面庫再刪掉該群組原本的成員中 `q_ref` 為 0 的中繼（它們是隨這張憑證上傳的） | 寫入測試（刪除） |

`cmdb` 的建立（`POST cmdb/system/certificate.local`、`.../certificate.intermediate-certificate`、`.../admin-certificate.local`、`.../admin-certificate.intermediate-ca`）在兩台實驗室設備上不論內容（PEM、base64、私鑰加密或不加密）都回 HTTP 500、errcode -7721「This certificate is invalid」，雖然設定 API 規格有列出。這是 2026-12-18 推送失敗（HTTP 500）的原因。`json_cert`、`json_inter_ca` 只出現在 7.6.0 的規格，8.0.8 也接受。管理介面庫沒有 JSON 的匯入（`system/admin-certificate.json_*` 設備直接斷線），改用 GUI 的 multipart 上傳：路徑與欄位由專案負責人 2026-12-18 從 GUI 的瀏覽器開發者工具擷取，寫入測試 v3（`fwb-lab-write-probe-v3.py`，2026-12-18，兩台）確認上傳、自動命名、標記、群組與刪除都可用，GUI 正在用的憑證不受影響。

物件名稱：`<憑證簡稱>-<到期日 yyyymmdd>`，最多 35 字。同名物件只有「有 CertRoboX 標記、而且（設備能告訴時）是同一張憑證」才沿用（W2-e），否則拒絕，不覆蓋。

管理介面推送時，GUI 換憑證可能斷線：回應遺失時用工作的釘選（含新憑證）重新讀取設定。換上新的 GUI 憑證後 FortiWeb 會重啟 HTTPS 服務，連線會被拒或被切斷一段時間（實驗室 2026-12-19，8.0.8：至少 7 秒）。所以 `management` 的 `bind`／`rollback` 送出設定後先等 10 秒，再每 2 秒讀一次設定，連續兩次都讀得到才往下，最多再等 90 秒，逾時回 `device_timeout`。送出設定時連不上（連線建立不起來，表示什麼都還沒送出）也會在 90 秒內重試，例如綁定失敗後馬上回滾。讀到的憑證不在釘選中（`device_trust_failed`）表示設定已經換掉，交給 agent 的 TLS 確認判斷。

## 憑證身分的判斷

- policy／SNI 庫：8.0.8 用 PEM 的 SHA-256；7.6.11 沒有 PEM，用序號＋簽發者／主體（序號格式 `08:5c:…:35 `，比對時去掉分隔與空白）。
- 管理介面庫不提供憑證內容；`management` 服務的指紋直接取自已釘選連線上設備出示的憑證。綁的是出廠 `defaulthttpscert` 時，`details` 帶 `default_fingerprint`（R-d），供從設備移除後的清理使用。
- 推送後 agent 的 TLS 確認是最後的判準。

## SNI 的注意事項

FortiWeb 的 policy 開啟 SNI 時，用戶端連線的 SNI 名稱符合某個 SNI 成員（含正規表示式，例如 `.*`）就會拿到該成員的憑證，不是 policy 的憑證。所以：

- `server_policy` 綁定的 SSL Check 名稱不能符合同一 policy 的 SNI 成員，否則位址出示的是 SNI 的憑證：8.0.8 在推送前就停下（`confirm_wrong_certificate`，M5 WP-4e）；7.6.11 不回報憑證內容，無法事先比對，推送後確認會不符並回滾。
- `sni` 推送前不比對：新網域在換憑證前，本來就可能出示 Server Policy 的憑證。
- `sni` 綁定要求 policy 已開啟 SNI（`sni enable`），SSL Check 名稱要符合該成員。

## HA

FortiWeb HA 的兩台設備管理位址各自獨立、服務 IP 共用；設定（含憑證、私鑰、server policy、SNI）由主機同步到其他成員，**設定只能在主機改**，送到次機的 API 可能失敗或被主機蓋掉（[Fortinet 技術文章](https://community.fortinet.com/fortiweb-40/technical-tip-managing-fortiweb-server-pools-through-rest-api-in-ha-deployments-227754)、[同步範圍](https://docs.fortinet.com/document/fortiweb/7.4.1/administration-guide/435480)）。

- 保護（2026-12-17）：每個工作（推送、移除、清理、讀取設備）一開始先查 `GET system/status.hastatus`；`cfg_sync_state` 是 `Secondary` 就以 `device_rejected`（「this FortiWeb is an HA secondary」）拒絕，設備不變。回 404 視為單機。唯讀診斷 v6（2026-12-17）確認兩台單機都回 200、`cfg_sync_state` 為 `Standalone`，保護不會擋住單機；實驗室沒有 HA，次機的回應未實機驗證。
- 目標設定：一組 HA＝一個目標，位址填主機的管理位址。主備切換後要手動改成新主機的位址，並重新釘選管理憑證指紋。
- 不含：自動找主機、目標記多個管理位址、推送後確認次機已同步、管理介面憑證（`system global`）是否同步到次機。這些另案設計（跨 FortiGate、FortiADC、Palo Alto 的 HA）。

## 讀取設備的 Server Policy 與 SNI（M5 WP-2b）

`inventory()`（Connector 介面的選用方法，2026-12-18 核准；見 `docs/decisions.md`「M5 WP-2b」）只用 GET，先做 HA 保護：

| 呼叫 | 用來 |
| --- | --- |
| `GET cmdb/server-policy/policy` | `server_policy` 的選項：`policy`；`details` 帶目前的 `certificate`，開啟 SNI 時帶 `sni` |
| `GET cmdb/system/certificate.sni`、`GET cmdb/system/certificate.sni/members?mkey={sni}` | `sni` 的選項：`sni`＋`domain`；`details.certificate`＝成員的 `local-cert`；`used_by`＝開啟 SNI、而且 `sni` 指向這個設定的 policy |
| `GET cmdb/system/certificate.local` | policy 庫的憑證：`managed`＝註解是「Managed by CertRoboX」，`references`＝`q_ref`，`used_by`＝使用它的 policy 與「SNI 設定 / 網域」 |

- 選項帶 `unsupported` 時畫面仍列出但標示原因，綁上去推送會被拒：`no_https`（policy 沒開 SSL）、`multiple_certificates`（多憑證）、`lets_encrypt`、`duplicate_domain`（同一 SNI 設定有兩個相同網域的成員，網域無法分辨）。
- 每張清單最多 500 筆、每個 `used_by` 最多 20 個名稱，超過時 `truncated`，畫面提示仍可手動輸入。出廠 `defaulthttpscert` 不在 cmdb 清單裡，所以不會列出。
- 讀取結果存在 `target_inventory`（每個目標只留最後一次成功的讀取）；`details` 只有名稱，不含設備回應的其他內容。

## ADOM（M5 WP-2i）

> **依文件實作，未實機驗證。** 實驗室沒有開了 ADOM 的 FortiWeb；以下依 Fortinet 的文件與設定 API 規格撰寫，自動測試用模擬 FortiWeb。有設備時先跑唯讀診斷（`fwb-adom-diag.py`，只有 GET），確認下面「待確認」的兩點。

- 登入：REST API 的 `Authorization` 是 base64 的 `{"username","password","vdom"}`，`vdom` 填 ADOM 名稱就是在那個 ADOM 裡操作。
- 綁定有 `adom` 時，這個綁定的讀回、上傳、綁定、清理、移除、讀回確認都用 `vdom: <ADOM>` 登入；HA 檢查（`system/status.hastatus`）與 `management` 服務一律用 `root`。沒有 `adom` 的綁定，請求與 WP-2 完全相同。
- 範圍的 `adom` 留空或填 `root` 都存成沒有這個鍵：與 ADOM 之前建立的綁定是同一個位置，不會有兩個綁定指向同一條 policy。名稱規則：英數開頭，英數、`.`、`_`、`-`，最長 31 字，大小寫要與設備相同。範圍建立後不能改（W1-c）。
- 讀取設備：FortiWeb 的 API 沒有列出 ADOM 的路徑，所以在目標參數 `adoms` 手動填。「從設備讀取」先讀 `root`，再逐一用各 ADOM 登入讀 Server Policy 與 SNI；選項的範圍帶 `adom`，憑證的「使用者」寫成 `<ADOM>: <policy>`。各 ADOM 讀到的憑證依名稱合併（憑證若是全域的就是同一個庫）。參數裡的 ADOM 在設備上不存在時，登入失敗（`device_auth_failed`），整次讀取失敗。從設備讀出 ADOM 清單的可能來源（`system/admin` 的 `domains`、`system/interface` 的 `adom`）待有設備時用診斷確認，之前維持手動填（專案負責人 2026-12-25 14:01）。
- 「沒人使用才刪除」的移除，讀取時也會讀這個綁定自己的 ADOM（即使目標參數沒有列）。移除前的提示（刪除對話框）依最後一次「從設備讀取」，綁定的 ADOM 沒有列在參數裡時看不到它的使用狀況，請把 ADOM 加進參數。
- 清理與移除的規則與 WP-2b／WP-3c 相同，在綁定的 ADOM 內進行：被參照的物件不刪，其他綁定保留的物件不刪。
- 待確認：
  1. 憑證放在哪裡：CLI 參考與管理手冊的「全域設定」清單把 X.509 憑證列為全域，但這份清單從 5.x 沿用至今。目前用 ADOM 的登入上傳，設備放在哪裡就用哪裡；若實機證實 ADOM 登入不能上傳，改成上傳用 `root`、綁定用 ADOM（只改 Connector 內部）。
  2. 參照數：憑證若是全域，`q_ref` 是否包含其他 ADOM 的使用；清理靠它保護其他 ADOM 正在用的物件。
- 開 ADOM：`config system global` → `set adom-admin enable`；管理員所屬的 ADOM 在 `system/admin` 的 `domains`。CertRoboX 的帳號要能進入綁定用到的每個 ADOM。

## 從設備移除

`management`：刪除綁定時勾選「也從設備移除這張憑證」：agent 以 `rollback` 綁回出廠 `defaulthttpscert`，確認管理埠不再出示這張憑證。成功後綁定刪除、指紋自動改釘換回的出廠憑證（M5 WP-4t；出廠憑證各台相同，見上方注意）。清理多信任 `default_fingerprint` 這一張，讀不到時改以移除後管理介面出示的憑證為準；連那張也看不到時，物件留在設備上並警告 `cleanup_failed`。

`server_policy`、`sni`（M5 WP-2b，W2b-b）：沒有出廠憑證可以綁回，所以**不改動 policy 或 SNI 的設定**，只在這張憑證已沒有人使用時刪除：

1. 刪除對話框先依最後一次讀取（`GET /api/bindings/{id}/removal`）告訴使用者能不能刪：這個綁定的 policy／SNI 仍在用這張憑證（`still_bound`），或其他 policy／SNI 在用（`still_used`）時不能勾選；可以在對話框「從設備重新讀取」。
2. 移除工作在設備上再確認一次：讀回綁定，若仍是我們推送的物件 → `remove_still_bound`（拒絕，設備不變）；policy／SNI 已不存在 → 視為已解除；再讀一次設備，物件仍有 `q_ref` 或被列為使用中 → `remove_still_used`；都不在設備上 → 成功（`remove_nothing_left`）。
3. 以 `cleanup` 刪除，保留清單是同一台設備其他綁定的目前版與上一版（M5 WP-3c；之前是空的）：只刪有 CertRoboX 標記、`q_ref` 為 0、不在保留清單的憑證與它的群組（與一般清理的規則相同，也會刪掉這個憑證庫中其他沒有被使用、也沒有綁定保留的標記物件）；中繼 CA（`crx-ca-*`）保留。這個綁定上傳過、但其他綁定也保留的物件（同名沿用）不刪，也不因其他綁定在使用而拒絕；只剩這種物件時結果為成功（`remove_kept_for_others`）。刪完再讀，仍在 → `remove_not_deleted`。policy／SNI 已不在設備上時，`cleanup` 視為它沒有使用任何物件。
4. 成功後綁定刪除；這次讀到的設備內容也存成最新的讀取。

## 錯誤對照

連不上 `device_unreachable`、逾時 `device_timeout`、指紋不符或沒有釘選 `device_trust_failed`、401 `device_auth_failed`、403／421 `device_rejected`（權限不足或來源不在信任主機）、400／405／500 與回應的 `errcode` 都是 `device_rejected`、404 `device_unsupported`；policy／SNI／網域不存在或格式不對 `device_invalid_params`；其他 `device_api_error`。錯誤說明只有方法與路徑，不含 FortiWeb 的回應內容。

## 實驗室測試

```sh
cd backend
uv run pytest -m lab tests/test_fortiweb_lab.py -s
```

前提：`lab/inventory.yaml` 有 `fortiweb` 項目（格式見 `lab/inventory.example.yaml`：管理位址、帳密、`policy`、服務位址與 `check_name`，選填 `sni`／`sni_domain`、`management: true`）；管理位址與服務位址都在實驗室網段；policy 已開 SSL，綁著一張可以換回的憑證。

步驟：1 記下開始的憑證 → 2 成功（A）→ 3 已回滾（B）→ 4 回滾失敗（C）→ 5 推送前連不到 → 6 綁回開始的憑證並清理；7 SNI（有 `sni` 才跑）；8 管理介面（`management: true` 才跑：成功、已回滾、從設備移除、綁回、清理）。

中途失敗時，在 FortiWeb GUI 把 policy／SNI 成員／`system global` 的憑證改回開始時的名稱，再刪除名稱以 `crx-lab-` 開頭、註解為「Managed by CertRoboX」的測試憑證。

錄製 fixtures：加 `CRX_LAB_RECORD=<目錄>` 執行，再用 `scripts/desensitize_fixtures.py` 去敏。FortiWeb 的 `cmdb/system/certificate.local` 與 `admin-certificate.local` 回應含 `private-key`、`passwd` 欄位（遮罩值）：去敏腳本依鍵名取代，檢查時要確認已換掉。序號的鍵名是 `serialNumber`，腳本目前只處理 `serial`，錄製前要補上（fixtures PR 處理）；只有去敏後的輸出可以離開 crx-dev，放進 repo 前逐檔檢查。

## 已知限制

- policy／SNI 庫的匯入、標記、群組與刪除經實驗室寫入測試確認（2026-12-18）；綁定與完整的推送流程（`tests/test_fortiweb_lab.py`）還沒在實機跑過。
- `management` 服務的匯入、標記、群組與刪除經寫入測試 v3 確認（2026-12-18）；FortiWeb-7611 實機推送成功（2026-12-19）。FortiWeb-808 的推送因 HTTPS 服務重啟沒有等而回滾失敗，已修正（見「寫入」下方說明），待重新推送確認。
- 從設備移除 `management` 時，推送前綁的不是出廠 `defaulthttpscert`，就不知道出廠憑證的指紋（管理介面庫不提供憑證內容），換回出廠憑證後的清理會因指紋不符停下（警告 `cleanup_failed`；2026-12-19 實機確認）。M5 WP-4t 起改以移除後管理介面出示的憑證繼續清理，這個做法尚未實機驗證。
- 管理介面庫無法判斷中繼是否已存在：每次推送新版本都會再上傳一份中繼（`Inter_Cert_<n>`），清理舊版本時隨它的群組刪除。中途失敗而沒刪掉的中繼（例如回應遺失）要在 GUI 手動刪除。
- 帳密是管理員密碼，不是 Token（見「認證與帳密」）。
- 出廠管理憑證各台相同，釘選出廠憑證無法分辨設備。
- 7.6.11 讀不到 policy／SNI 憑證的 PEM，`read_binding` 的指紋留空，以序號／主體判斷是否同一張。推送紀錄與強制推送的確認只有序號可用（M5 WP-4t）。
- policy 庫的中繼 CA 不會被刪除（可能有其他群組使用）；群組不寫標記（診斷沒有看到群組的註解欄位），清理只刪屬於有標記的憑證（`<名稱>_chaincagrp` 或 WP-2d 之前的同名群組）、而且沒有被參照的群組。
- 只驗證反向代理模式。
- ADOM（M5 WP-2i）依文件實作、未實機驗證；憑證放在全域或各 ADOM、參照數是否跨 ADOM 都待實機確認（見「ADOM」）。ADOM 清單要手動填在目標參數（API 沒有列出 ADOM 的路徑）。
- HA 只有「次機拒絕寫入」的保護，主備切換後要手動改目標位址（見「HA」）。
- 讀取設備的結果是當時的快照：下拉清單與刪除前的提示依最後一次讀取，推送與移除工作都會在設備上再確認。
- `server_policy`／`sni` 的移除不會解除 policy／SNI 的設定；要先在設備上改用其他憑證。
- 私鑰在 Python 記憶體中會有無法覆寫的副本（與其他 Connector 相同）。
