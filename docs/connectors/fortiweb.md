# FortiWeb Connector

程式：`backend/app/connectors/fortiweb.py`（M5 WP-2）。設計與決定見 `docs/decisions.md`「M5 WP-2：FortiWeb Connector」（W2-a～W2-j）。

> **實機驗證狀態：讀取路徑已驗證；policy／SNI 庫的匯入經實驗室寫入測試確認（2026-12-18），管理介面憑證庫的匯入在實機被拒（見「已知限制」）。** 2026-12-16～17 在實驗室 FortiWeb 7.6.11（FortiWeb-7611）與 8.0.8（FortiWeb-808）跑唯讀診斷（只有 GET，`fwb-lab-diag.py` v1～v5，使用者 `crx`），確認了下方「讀取」的路徑與欄位。寫入路徑依 Fortinet 的設定 API 規格（Swagger，`/api/v2.0/cmdb`，FortiWeb 7.6.0 與 8.0.0 的 system／waf／wad，專案負責人 2026-12-17 提供），`pytest -m lab tests/test_fortiweb_lab.py` 還沒在實機跑過。自動測試用程式內的模擬 FortiWeb（`backend/tests/fortiweb_fake.py`），依診斷結果撰寫。實機錄製的 fixtures 之後另開 PR（見「實驗室測試」）。

## 範圍

- 一個目標＝一台 FortiWeb（只驗證反向代理模式；W2-h）。ADOM 不支援，`vdom` 一律 `root`（W2-d）。
- 三種服務（W2-b、W2-j）：

| 服務 | 換的是 | 參數（綁定的 scope） | 從設備移除 |
| --- | --- | --- | --- |
| `management` | 管理介面（GUI 與 REST API）的憑證，`config system global` 的 `https-certificate` | 無（`management_service`，推送會改變釘選的指紋） | 可以：換回出廠 `defaulthttpscert` |
| `server_policy` | 一條 server policy 的 HTTPS 憑證 | `policy`：policy 名稱 | 不提供（沒有出廠憑證；W2-f） |
| `sni` | SNI 設定中一個網域的憑證 | `sni`：SNI 設定名稱；`domain`：成員的網域（完全相同，含正規表示式寫法） | 不提供（W2-f） |

- HA 叢集：只做保護，見下方「HA」。
- 不含：Let's Encrypt 憑證（`certificate-type enable` 的 policy／成員回 `device_unsupported`）、多憑證（`multi-certificate` 或 `multi-local-cert` 開啟時回 `device_unsupported`）、沒開 SSL 的 policy（`device_unsupported`）、憑證群組（`certificate-group`）。

## 目標設定

| 欄位 | 值 |
| --- | --- |
| 種類 | `fortiweb` |
| 主機 | FortiWeb 的 DNS 名稱或 IP（SNI 與 Host 用這個） |
| IP | 管理位址（建議填，agent 只連這個位址） |
| 埠 | HTTPS 管理埠（預設 443） |
| 參數 | 無 |
| 帳密 | `username`、`password`：專用管理員帳號（密碼只能寫入，不會顯示） |
| 綁定 | 依上表選服務與參數；`server_policy`、`sni` 的 SSL Check 位址填服務位址（例如 `a.lab.example@172.16.0.162:443`） |

建好目標後先釘選管理介面的指紋（「讀取目前指紋」）。沒有釘選的目標，Connector 不會送出帳密（`device_trust_failed`）。

**注意：** 所有 FortiWeb VM 出廠的管理憑證都一樣（兩台實驗室 VM 的 SHA-256 都是 `B0:DB:FF:67:…:66:FF:5E`），釘選出廠憑證**無法分辨是哪一台設備**。建議先用 `management` 服務推一張自己的憑證，或在 FortiWeb 上換掉出廠憑證後再釘選。

## 認證與帳密

FortiWeb REST API（`/api/v2.0`）沒有 API Token（W2-a）。每個請求帶 `Authorization: base64({"username": …, "password": …, "vdom": "root"})`（不是 `Basic`）。所以中控台保存的是**管理員密碼**，不是可單獨撤銷的 Token：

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
| `upload`（管理介面庫） | `POST cmdb/system/admin-certificate.intermediate-ca` `{"data": {"name", "certificate"}}`、`POST cmdb/system/admin-certificate.local` `{"data": {"name", "type", "status", "certificate", "private-key", "passwd", "flag": "0"}}`（照規格） | **實機拒絕**（errcode -7721），可用的寫法待確認，見「已知限制」 |
| `upload` 標記 | `PUT cmdb/system/{certificate.local｜admin-certificate.local}?mkey={名稱}` `{"data": {"comment": "Managed by CertRoboX"}}` | policy 庫：寫入測試；管理介面庫：規格 |
| `upload` 群組 | 有中繼時建立與物件同名的群組並加入成員（`cmdb/system/certificate.intermediate-certificate-group` 或 `.../admin-certificate.intermediate-ca-group`，成員 `/members?mkey=`） | policy 庫：寫入測試；管理介面庫：規格（成員路徑規格沒有列出，照 policy 庫的寫法） |

`cmdb` 的建立（`POST cmdb/system/certificate.local`、`.../certificate.intermediate-certificate`、`.../admin-certificate.local`、`.../admin-certificate.intermediate-ca`）在兩台實驗室設備上不論內容（PEM、base64、私鑰加密或不加密）都回 HTTP 500、errcode -7721「This certificate is invalid」，雖然設定 API 規格有列出。這是 2026-12-18 推送失敗（HTTP 500）的原因。`json_cert`、`json_inter_ca` 只出現在 7.6.0 的規格，8.0.8 也接受。
| `bind`／`rollback` | `PUT cmdb/server-policy/policy?mkey={policy}` `{"data": {"certificate", "intermediate-certificate-group"}}`；`PUT cmdb/system/certificate.sni/members?mkey={sni}&sub_mkey={id}` `{"data": {"local-cert", "inter-group"}}`；`PUT cmdb/system/global` `{"data": {"https-certificate", "https-intermediate-certificate"}}`。之後重新讀取，不是新物件就 `device_api_error`（「the device did not take the certificate」） | `system/global` 規格；server policy 與 SNI 成員是技術文章（server-policy 模組的規格沒有提供） |
| `commit` | — （設定即時生效） | |
| `cleanup` | `DELETE cmdb/system/{…local}?mkey={名稱}`，同名群組也刪 | 規格 |

物件名稱：`<憑證簡稱>-<到期日 yyyymmdd>`，最多 35 字。同名物件只有「有 CertRoboX 標記、而且（設備能告訴時）是同一張憑證」才沿用（W2-e），否則拒絕，不覆蓋。

管理介面推送時，GUI 換憑證可能斷線：回應遺失時用工作的釘選（含新憑證）重新讀取設定。

## 憑證身分的判斷

- policy／SNI 庫：8.0.8 用 PEM 的 SHA-256；7.6.11 沒有 PEM，用序號＋簽發者／主體（序號格式 `08:5c:…:35 `，比對時去掉分隔與空白）。
- 管理介面庫不提供憑證內容；`management` 服務的指紋直接取自已釘選連線上設備出示的憑證。綁的是出廠 `defaulthttpscert` 時，`details` 帶 `default_fingerprint`（R-d），供從設備移除後的清理使用。
- 推送後 agent 的 TLS 確認是最後的判準。

## SNI 的注意事項

FortiWeb 的 policy 開啟 SNI 時，用戶端連線的 SNI 名稱符合某個 SNI 成員（含正規表示式，例如 `.*`）就會拿到該成員的憑證，不是 policy 的憑證。所以：

- `server_policy` 綁定的 SSL Check 名稱不能符合同一 policy 的 SNI 成員，否則推送後確認會不符並回滾。
- `sni` 綁定要求 policy 已開啟 SNI（`sni enable`），SSL Check 名稱要符合該成員。

## HA

FortiWeb HA 的兩台設備管理位址各自獨立、服務 IP 共用；設定（含憑證、私鑰、server policy、SNI）由主機同步到其他成員，**設定只能在主機改**，送到次機的 API 可能失敗或被主機蓋掉（[Fortinet 技術文章](https://community.fortinet.com/fortiweb-40/technical-tip-managing-fortiweb-server-pools-through-rest-api-in-ha-deployments-227754)、[同步範圍](https://docs.fortinet.com/document/fortiweb/7.4.1/administration-guide/435480)）。

- 保護（2026-12-17）：每個工作（推送、移除、清理）一開始讀取綁定時先查 `GET system/status.hastatus`；`cfg_sync_state` 是 `Secondary` 就以 `device_rejected`（「this FortiWeb is an HA secondary」）拒絕，設備不變。回 404 視為單機。**未實機驗證**：實驗室沒有 HA，單機時這個路徑的回應待唯讀診斷 v6 確認。
- 目標設定：一組 HA＝一個目標，位址填主機的管理位址。主備切換後要手動改成新主機的位址，並重新釘選管理憑證指紋。
- 不含：自動找主機、目標記多個管理位址、推送後確認次機已同步、管理介面憑證（`system global`）是否同步到次機。這些另案設計（跨 FortiGate、FortiADC、Palo Alto 的 HA）。

## 從設備移除（`management`）

刪除 `management` 綁定時勾選「也從設備移除這張憑證」：agent 以 `rollback` 綁回出廠 `defaulthttpscert`，確認管理埠不再出示這張憑證。成功後綁定刪除、指紋從釘選中移除，要重新「讀取目前指紋」比對後釘選（出廠憑證各台相同，見上方注意）。清理只多信任 `default_fingerprint` 這一張；讀不到時物件留在設備上並警告 `cleanup_failed`。`server_policy`、`sni` 不提供移除。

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
- **`management` 服務目前推不上去**：管理介面憑證庫沒有找到設備接受的匯入寫法（`cmdb` 建立被拒，`system/admin-certificate.*` 的 JSON 寫法設備直接斷線）。推送會在 `upload` 以 `device_rejected` 失敗，設備不變。要從 FortiWeb GUI 的請求找出正確寫法後另案修正。
- 帳密是管理員密碼，不是 Token（見「認證與帳密」）。
- 出廠管理憑證各台相同，釘選出廠憑證無法分辨設備。
- 7.6.11 讀不到 policy／SNI 憑證的 PEM，`read_binding` 的指紋留空，以序號／主體判斷是否同一張。
- 中繼 CA 不會被刪除（可能有其他群組使用）；群組不寫標記（診斷沒有看到群組的註解欄位），清理只刪與有標記的憑證同名、而且沒有被參照的群組。
- 只驗證反向代理模式。
- HA 只有「次機拒絕寫入」的保護，主備切換後要手動改目標位址（見「HA」）。
- 私鑰在 Python 記憶體中會有無法覆寫的副本（與其他 Connector 相同）。
