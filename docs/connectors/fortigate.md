# FortiGate Connector（管理介面）

程式：`backend/app/connectors/fortigate.py`（M4 WP-6）。設計與決定見 `docs/decisions.md`「M4 WP-6：FortiGate management Connector」（W6-a～W6-h）。

> **實機驗證狀態：已驗證（三種情境）。** 2026-12-10 在實驗室 FG-VM（FortiOS 7.2.14，沒有開多 VDOM，管理埠 443）跑 `pytest -m lab tests/test_fortigate_lab.py`：第一次 4／7（重複匯入 CA），依實機回應修正（PR #57）後重跑 7／7（見下方「實機測試紀錄」）。FG100F 沒有跑。自動測試用的是程式內的模擬 FortiGate（`backend/tests/fortigate_fake.py`），已依實機改寫。FG-VM 實機錄下並去敏後的回應存放在 `backend/tests/fixtures/fortigate/`（W6-h，2026-12-11），由 `tests/test_fortigate_replay.py` 重播。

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
| `read_binding` | `GET cmdb/system/global`、`GET monitor/system/certificate/download?mkey={名稱}&type=local` | `admin-server-cert` 是目前的物件；指紋由下載的 PEM 計算。內建的 `self-sign` 下載回 404，指紋留空，由 agent 的 TLS 確認補 |
| `upload` | `GET cmdb/vpn.certificate/ca`、`GET monitor/system/certificate/download?mkey={名稱}&type=ca`、`POST monitor/vpn-certificate/ca/import`、`POST monitor/vpn-certificate/local/import`、`GET cmdb/vpn.certificate/local/{名稱}`、`PUT cmdb/vpn.certificate/local/{名稱}` | 1. 中繼匯入 CA 庫（`import_method=file`、`scope=global`），已有相同指紋就跳過，自簽根不送（W6-b）。CA 清單的 `ca` 欄位是空的（7.2.14），所以 `source` 不是 `bundle` 的 CA 逐一下載比對；重複匯入會回 HTTP 500。2. 憑證與私鑰在記憶體組成 PKCS#12（PBES2／AES-256／SHA-256，隨機一次性密碼），`type=pkcs12`、`scope=global` 匯入（W6-a）。3. 在物件的 `comments` 寫入「Managed by CertRoboX」（W6-d）。名稱已存在就拒絕，不覆蓋 |
| `bind` | `PUT cmdb/system/global` `{"admin-server-cert": 名稱}` | 換憑證時 HTTPS 服務可能先斷線再回應：回應遺失時重新讀取設定，是新物件才算成功（W6-e） |
| `commit` | — | FortiOS 設定即時生效 |
| `rollback` | `PUT cmdb/system/global` | 舊物件還在設備上，直接綁回推送前的物件 |
| `cleanup` | `GET cmdb/vpn.certificate/local`、`DELETE cmdb/vpn.certificate/local/{名稱}` | 只刪「有 CertRoboX 標記、不在保留清單、不是目前綁定」的 local 憑證；被其他設定使用而被拒絕的跳過。CA 庫不刪 |

物件名稱：`<憑證簡稱>-<到期日 yyyymmdd>`；FortiOS 的 local 憑證名稱最多 35 字，簡稱過長時截短、保留日期。

從設備移除（M4 WP-7，W6-f）：刪除綁定時勾選「也從設備移除這張憑證」，agent 以 `rollback` 綁回出廠的 `Fortinet_GUI_Server`，再確認管理埠不再出示這張憑證。成功後綁定刪除、指紋從釘選中移除；管理介面換回出廠憑證，**要重新「讀取目前指紋」比對後釘選**。移除後的清理（R-d，M4 收尾 2026-12-10）：`read_binding` 經已釘選的連線下載 `Fortinet_GUI_Server`，把它的指紋放在 `details`（`default_fingerprint`）。移除工作綁回出廠憑證後，`cleanup` 只多信任這一張，所以能刪掉匯入的物件與私鑰；不信任推送後確認看到的其他憑證。下載不到出廠憑證時，維持原本行為：`cleanup` 連不上，警告 `cleanup_failed`，物件留在設備上（已解除綁定、有標記），由之後的延後清理或手動刪除。移除成功後目標仍要由人重新讀取指紋並釘選（R-d 原決定，不自動釘選）。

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

（開始時用的若是別的憑證，例如 FG-VM 的 `self-sign`，就改回那個名稱。）

步驟：記下開始的憑證 → 成功（A）→ 已回滾（B，故障注入 `postcheck_mismatch`，綁回 A）→ 回滾失敗（C，再加 `skip_rollback`）→ 推送前連不到（關閉的埠）→ 推送 E 後從設備移除（回到 `Fortinet_GUI_Server`，清理刪掉 E，沒有 `cleanup_failed`）→ 綁回開始的憑證並清理。

錄下 API 回應（做 `tests/fixtures/fortigate/` 用，M4 收尾 FX-a）：執行時加上 `CRX_LAB_RECORD=<目錄>`，每個 API 回應存成一個 JSON（只有回應，不含請求內容與 Token），再用 `uv run python scripts/desensitize_fixtures.py <目錄> <輸出目錄>` 去敏。只有去敏後的輸出可以離開 crx-dev，放進 repo 前要逐檔檢查。2026-12-11 錄下的回應在 `tests/fixtures/fortigate/`。`tests/replay_device.py` 會依錄下的順序重播；Connector 的請求和錄下的不同時，重播測試就失敗。改了 Connector 的請求順序之後，要重新錄製。

## 已知限制

- 換管理憑證時是否斷線（W6-e）還沒觀察到：兩次實機測試的綁定都直接收到回應。
- FG-VM 的 CA 庫有一張序號不是正數的 CA，cryptography 讀取時發出棄用警告；未來版本會改成 `ValueError`，那時這張 CA 會被當成讀不到而略過比對（不影響推送）。
- 開多 VDOM 的 FortiGate 還沒測過（FG-VM、FG100F 都沒有開）。
- 實機測試用的 REST API 管理員設定檔權限，尚未記錄是否為上面「權限與 Token」的最小權限。
- 私鑰與 PKCS#12 在 Python 記憶體中會有無法覆寫的副本（與模式 A 本機通道的限制相同）。
- 從設備移除後，讀不到出廠憑證時，匯入的物件會留在設備上（見上方）。
- 出廠管理憑證名稱 `Fortinet_GUI_Server` 是 FortiOS 7.2 起的名稱；更舊的版本不在 M4 範圍。FG-VM（7.2.14）上有這張憑證（`source=factory`），但開始時管理介面用的是內建的 `self-sign`；從設備移除一律換回 `Fortinet_GUI_Server`，不是換回推送前的憑證。

## 實機測試紀錄

| 日期 | 設備 | 結果 |
| --- | --- | --- |
| 2026-12-10 10:07 | FG-VM（FortiOS 7.2.14，無多 VDOM，管理埠 443） | 4 通過、3 失敗。通過：記下開始憑證（`self-sign`）、成功（CA 匯入 `scope=global`、PKCS#12 AES-256 匯入、綁定、推送後確認）、推送前連不到、清理（綁回 `self-sign`、`DELETE`）。失敗：已回滾、回滾失敗、從設備移除，三者都在第二次匯入同一張中繼 CA 時 HTTP 500（`failed_unchanged`，設備沒變）。原因：`cmdb/vpn.certificate/ca`、`.../local` 的 `ca`／`certificate` 欄位是空的，比對不到已有的 CA；改用 `monitor/system/certificate/download` 比對（PR #57） |
| 2026-12-10 11:01 | FG-VM（同上，main `d3382d7`） | 7／7 通過（200 秒）：記下開始憑證（`self-sign`）、成功、已回滾（綁回 A）、回滾失敗、推送前連不到、從設備移除（換回 `Fortinet_GUI_Server`，成功；清理連不上，警告 `cleanup_failed`，與「從設備移除」段落所述相同）、清理（綁回 `self-sign`，刪除 4 張測試憑證） |
| 2026-12-11 | FG-VM（同上，main `394daa3`，開錄製） | 6／7。第 1～6 步通過。第 6 步從設備移除後，清理刪掉 A、B、C、E，沒有 `cleanup_failed`（R-d 實機確認）。第 7 步 `device_trust_failed`：綁回 `self-sign` 後，測試太早讀取設備出示的憑證當作 pin，FortiOS 還沒換好。綁回本身成功。測試已改為等換好再釘選（PR B），待下一次測試確認 |
