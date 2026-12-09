# FortiGate Connector（管理介面）

程式：`backend/app/connectors/fortigate.py`（M4 WP-6）。設計與決定見 `docs/decisions.md`「M4 WP-6：FortiGate management Connector」（W6-a～W6-h）。

> **實機驗證狀態：尚未驗證。** 下面的 API 路徑與行為依 FortiOS 7.2 文件寫成，自動測試用的是程式內的模擬 FortiGate（`backend/tests/fortigate_fake.py`）。依 `.claude/rules/connectors.md`，要在實驗室 FG100F（FortiOS v7.2.13，管理埠 9443）跑過 `pytest -m lab tests/test_fortigate_lab.py` 才算數；跑過後在本檔記錄結果，並把去敏後的回應存到 `backend/tests/fixtures/fortigate/`（W6-h）。

## 範圍

- 換 FortiGate HTTPS 管理介面的憑證（`config system global` 的 `admin-server-cert`）。一個目標＝一台 FortiGate。
- 服務只有 `management`，也就是管理介面本身（`management_service`），推送會改變釘選的指紋（M4-Q16）。
- 不含 SSL VPN、captive portal（M5）；不支援 HA 叢集（M4 只測單機）；不含 FortiManager 代管的設備。
- 不需要 VDOM 參數（W6-c）：管理介面憑證是全域設定，憑證一律以 `scope=global` 匯入。

## 目標設定

| 欄位 | 值 |
| --- | --- |
| 種類 | `fortigate` |
| 主機 | FortiGate 的 DNS 名稱或 IP（SNI 與 Host 用這個） |
| IP | 管理位址（建議填，agent 只連這個位址） |
| 埠 | HTTPS 管理埠（`admin-sport`，預設 443；實驗室 FG100F 是 9443） |
| 參數 | 無 |
| 帳密 | `api_token`：REST API 管理員的 Token（只能寫入，不會顯示） |
| 綁定 | 服務 `management`；SSL Check 位址可留空（自動用目標的 `主機@登錄IP:埠`） |

建好目標後先釘選管理介面的指紋：「讀取目前指紋」與 FortiGate 上的憑證比對（網頁介面「系統 → 憑證」），一致再釘選。沒有釘選的目標，Connector 不會送出 Token（`device_trust_failed`）。

## 使用的 API（`/api/v2`，待實機驗證）

| 步驟 | 呼叫 | 說明 |
| --- | --- | --- |
| `read_binding` | `GET cmdb/system/global`、`GET cmdb/vpn.certificate/local/{名稱}` | `admin-server-cert` 是目前的物件；指紋由該物件的 `certificate`（PEM）計算，讀不到時留空，由 agent 的 TLS 確認補 |
| `upload` | `GET cmdb/vpn.certificate/ca`、`POST monitor/vpn-certificate/ca/import`、`POST monitor/vpn-certificate/local/import`、`PUT cmdb/vpn.certificate/local/{名稱}` | 1. 中繼匯入 CA 庫（`import_method=file`、`scope=global`），已有相同指紋就跳過，自簽根不送（W6-b）。2. 憑證與私鑰在記憶體組成 PKCS#12（PBES2／AES-256／SHA-256，隨機一次性密碼），`type=pkcs12`、`scope=global` 匯入（W6-a）。3. 在物件的 `comments` 寫入「Managed by CertRoboX」（W6-d）。名稱已存在就拒絕，不覆蓋 |
| `bind` | `PUT cmdb/system/global` `{"admin-server-cert": 名稱}` | 換憑證時 HTTPS 服務可能先斷線再回應：回應遺失時重新讀取設定，是新物件才算成功（W6-e） |
| `commit` | — | FortiOS 設定即時生效 |
| `rollback` | `PUT cmdb/system/global` | 舊物件還在設備上，直接綁回推送前的物件 |
| `cleanup` | `GET cmdb/vpn.certificate/local`、`DELETE cmdb/vpn.certificate/local/{名稱}` | 只刪「有 CertRoboX 標記、不在保留清單、不是目前綁定」的 local 憑證；被其他設定使用而被拒絕的跳過。CA 庫不刪 |

物件名稱：`<憑證簡稱>-<到期日 yyyymmdd>`；FortiOS 的 local 憑證名稱最多 35 字，簡稱過長時截短、保留日期。

從設備移除（M4 WP-7，W6-f）：刪除綁定時勾選「也從設備移除這張憑證」，agent 以 `rollback` 綁回出廠的 `Fortinet_GUI_Server`，再確認管理埠不再出示這張憑證。成功後綁定刪除、指紋從釘選中移除；管理介面換回出廠憑證，**要重新「讀取目前指紋」比對後釘選**。移除後的 `cleanup` 會因為指紋已改變而連不上（警告 `cleanup_failed`），所以匯入的物件會留在設備上（已解除綁定、有標記），之後同一台設備的延後清理會刪掉，也可以手動刪。

認證：`Authorization: Bearer <token>` 標頭；**不用** `access_token` 查詢參數（網址會進 log）。Token 與 PKCS#12 密碼不寫 log、例外與結果。

錯誤對照：連不上 `device_unreachable`、連線逾時 `device_timeout`、指紋不符或沒有釘選 `device_trust_failed`、401 `device_auth_failed`、403 `device_rejected`（權限不足或來源不在信任主機）、400／405／424／500 與 `status: error` 都是 `device_rejected`、404 `device_unsupported`、其他 `device_api_error`。錯誤說明只有方法與路徑，不含 FortiGate 的回應內容。

## 權限與 Token

1. 建一個管理員設定檔（例如 `crx-cert`）：「系統」設定讀寫（CLI：`set sysgrp custom`、`config sysgrp-permission` 裡 `set cfg read-write`），其他全部 `none`。
2. 「系統管理員 → 建立 → REST API 管理員」：設定檔用上面那個；**信任主機只填 crx-dev 對外連到 FortiGate 的位址**；有 VDOM 時要能管理全域設定。
3. 產生的 API 金鑰只顯示一次。實驗室：寫進 `lab/inventory.yaml`（格式見 `lab/inventory.example.yaml`）；中控台：目標頁的「帳密」。不要貼進對話、commit 或 issue。

實機測試時確認：上面的設定檔權限是否足夠匯入憑證、修改 `admin-server-cert`（不足時記在這裡）。

## 實驗室測試

```sh
cd backend
uv run pytest -m lab tests/test_fortigate_lab.py -s
```

前提：crx-dev 連得到 FortiGate 的管理埠；`lab/inventory.yaml` 已填；`deploy/.env` 的 `CRX_AGENT_DEVICE_NETWORKS` 含 `172.16.0.0/24`（中控台實際推送時需要）。測試會換掉管理介面的憑證（測試用的臨時 CA 與憑證），最後綁回開始時的憑證並刪掉有標記的測試憑證；測試 CA 會留在 CA 庫。中途失敗時，從主控台（console port）或另一個管理連線執行：

```text
config system global
    set admin-server-cert Fortinet_GUI_Server
end
```

步驟：記下開始的憑證 → 成功（A）→ 已回滾（B，故障注入 `postcheck_mismatch`，綁回 A）→ 回滾失敗（C，再加 `skip_rollback`）→ 推送前連不到（關閉的埠）→ 推送 E 後從設備移除（回到 `Fortinet_GUI_Server`）→ 綁回開始的憑證並清理。

## 已知限制

- 尚未實機驗證（見最上面）。API 細節（`scope=global` 在沒有 VDOM 時是否接受、`cmdb/vpn.certificate/local` 是否回 `certificate` 欄位、換管理憑證時是否斷線）都待實機確認。
- PKCS#12 用 PBES2／AES-256；若 FortiOS 7.2 不接受，實機測試時改為 3DES 並記錄。
- 私鑰與 PKCS#12 在 Python 記憶體中會有無法覆寫的副本（與模式 A 本機通道的限制相同）。
- 從設備移除後，匯入的物件留在設備上（見上方）。
- 出廠管理憑證名稱 `Fortinet_GUI_Server` 是 FortiOS 7.2 起的名稱；更舊的版本不在 M4 範圍。
