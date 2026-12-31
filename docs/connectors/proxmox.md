# Proxmox VE Connector

程式：`backend/app/connectors/proxmox.py`（M4 WP-5b）。設計與決定見 `docs/decisions.md`「M4 實驗室設備與順序」「M4 WP-5a」「M4 WP-5b」。

> **實機驗證狀態：已驗證（四種情境＋從設備移除）。** 2026-12-10 15:09 在實驗室 PVE249（Proxmox VE 9.1.5，節點 `pve249`，main `ce5d642`）跑 `pytest -m lab tests/test_proxmox_lab.py`：**8／8 通過**，成功、已回滾（重傳與刪除自訂憑證兩種）、回滾失敗、推送前連不到、從設備移除都在實機確認。過程中發現並修正兩個重新載入的問題：兩次重新載入太接近會讓 pveproxy 停掉（PR #59），以及重新載入後舊 worker 還會出示舊憑證幾秒（PR #60），見下方「重新載入」與「實機測試紀錄」。自動測試用的是程式內的假節點（`backend/tests/proxmox_fake.py`）。

## 範圍

- 換一個節點管理介面（pveproxy，預設埠 8006）的憑證。一個目標＝一個節點（W5-f）；叢集的每個節點各建一個目標。
- 服務只有 `management`，也就是管理介面本身（設備定義的 `management_service`），所以推送會改變釘選的指紋（M4-Q16）。
- 不含 ACME、不含叢集 CA（`pve-root-ca.pem`）。

## 目標設定

| 欄位 | 值 |
| --- | --- |
| 種類 | `proxmox` |
| 主機 | 節點的 DNS 名稱或 IP（SNI 與 Host 用這個） |
| IP | 管理位址（建議填，agent 只連這個位址） |
| 埠 | 8006 |
| 參數 | `node`：節點名稱，與節點上 `hostname` 完全相同、**大小寫也要一樣**，例如 PVE249 這台是 `pve249`。大小寫不同時，pveproxy 會把請求當成別的節點轉送，回 HTTP 596（`device_api_error`） |
| 帳密 | `token_id`（`使用者@realm!Token名稱`）、`token_secret`（建立 Token 時顯示一次的 UUID） |
| 綁定 | 服務 `management`；SSL Check 位址可留空（自動用目標的 `主機@登錄IP:8006`），或填 `主機@IP:8006` |

建好目標後先釘選管理介面的指紋：`POST /api/targets/{id}/pins/fetch` 讀出目前的指紋，與節點上的指紋比對（網頁介面「系統 → 憑證」或 `pvenode cert info`），一致再 `PUT /api/targets/{id}/pins`。沒有釘選的目標，Connector 不會送出 Token（結果 `device_trust_failed`）。

**管理介面換了憑證（M5 WP-4t）：** 釘選過的目標，節點改出示別張憑證時，下一個工作會自動改釘新的指紋並繼續，寫稽核並顯示在通知鈴。能攔截中控台與節點之間連線的人因此可以冒充節點並收到 Token。降低風險的做法：節點防火牆的 8006 只開放中控台與管理者、管理網段獨立、Token 只給最小權限；收到「管理介面憑證已變更」而不是自己換的，立即檢查節點並更換 Token。

## 使用的 API（`/api2/json`）

| 步驟 | 呼叫 | 說明 |
| --- | --- | --- |
| `read_binding` | `GET /nodes/{node}/certificates/info` | 有 `pveproxy-ssl.pem`（自訂憑證）就是它，否則是節點自己的 `pve-ssl.pem`。指紋由回應裡的 PEM 計算 |
| `upload` | `POST /nodes/{node}/certificates/custom` | 表單：`certificates`（葉憑證＋中繼，不含自簽根）、`key`（PEM，無密碼）、`force=1`、`restart=0`。只寫檔，pveproxy 還在送舊憑證（W5-g） |
| `bind` | `POST /nodes/{node}/services/pveproxy/reload`，再以 `GET /nodes/{node}/tasks/{upid}/status` 等它結束 | pveproxy 重新載入，新憑證生效。重新載入是背景工作：Connector 每秒查一次工作狀態，等到 `stopped` 且 `exitstatus` 為 `OK`（最多 60 秒），再多等 10 秒讓 pveproxy 重啟完成才回傳（見下方「重新載入」）。結果由 agent 的推送後確認判斷（第一次等 5 秒，之後 5／10／20／40 秒） |
| `commit` | — | 不用做事 |
| `rollback` | `DELETE /nodes/{node}/certificates/custom`＋重新載入 | 只在推送前是 `pve-ssl.pem` 時（W5-c）。推送前是自訂憑證時，舊檔已被覆蓋，由 agent 重傳憑證庫的舊版本（M4-Q15） |
| `cleanup` | — | 只有一個位置，沒有舊物件可刪 |

### 重新載入

重新載入的背景工作在 `pveproxy restart` 送出 HUP 後就結束，之後 pveproxy 主程序還要約 2 秒重新啟動。這段時間再收到一次 HUP，pveproxy 會整個停掉（2026-12-10 實機：兩次重新載入相隔 3 秒，服務變成 `inactive`，管理介面連不上）。新的 worker 在 HUP 後約 2 秒啟動，舊的 worker 還會再出示舊憑證約 5 秒才結束（journal：`worker … started` 之後 5 秒才 `worker exit`）；這段時間做 TLS 檢查，可能拿到舊憑證。所以每次重新載入（`bind`、`rollback`）都等背景工作結束再多等 10 秒，下一次重新載入或檢查不會落在這段空窗（原本 5 秒，2026-12-10 第五次實機測試發現不夠，改為 10 秒）。

等待期間：
- 連線被中斷或逾時：pveproxy 正在重啟，繼續查。
- 憑證指紋不符：節點已經改出示別張憑證，也就是已重啟完成，結束等待（例如從設備移除時，目標只釘選了自訂憑證）。指紋檢查在送出 Token 之前，不會把 Token 送給未釘選的憑證。
- 工作結束但 `exitstatus` 不是 `OK`：`device_api_error`；60 秒內沒結束：`device_timeout`。

查工作狀態需要的權限：依 PVE API 文件，查自己建立的工作不需額外權限，查別人的工作要 `/nodes/<節點>` 的 `Sys.Audit`；上面的角色兩者都滿足。實機尚未另外確認。

從設備移除（M4 WP-7）：刪除綁定時勾選「也從設備移除這張憑證」，agent 以 `rollback` 綁回出廠預設 `pve-ssl.pem`（`DELETE /nodes/{node}/certificates/custom`＋重新載入），再確認 8006 不再出示這張憑證的任何版本。成功後綁定刪除、這張憑證的指紋從釘選中移除；管理介面換回節點自己的憑證，指紋自動改釘那一張（M5 WP-4t）。

認證：`Authorization: PVEAPIToken=<token_id>=<token_secret>`。不寫 log、例外與結果。

錯誤對照：連不上 `device_unreachable`、逾時 `device_timeout`、指紋不符或沒有釘選 `device_trust_failed`、401 `device_auth_failed`、403 `device_rejected`（Token 缺權限）、400 `device_rejected`、404／501 `device_unsupported`、其他 `device_api_error`（例如節點名稱不在叢集裡時 PVE 回 500）。錯誤說明只有方法與路徑，不含 PVE 的回應內容。

## 權限與 Token（W5-a）

用專用帳號，不用 `root@pam`。在節點上（root 的 shell）：

```sh
pveum user add crx@pve --comment "CertRoboX"
pveum role add CertRoboXCert --privs "Sys.Audit Sys.Modify"
pveum acl modify /nodes/pve249 --users crx@pve --roles CertRoboXCert
pveum user token add crx@pve certrobox --privsep 1
pveum acl modify /nodes/pve249 --tokens 'crx@pve!certrobox' --roles CertRoboXCert
```

- Token 開權限分離（`--privsep 1`）：Token 的權限是使用者與 Token 兩者 ACL 的交集，所以兩個都要授權。
- `Sys.Modify` 是上傳、刪除自訂憑證與重新載入 pveproxy 需要的；`Sys.Audit` 讀節點資訊。權限路徑 `/nodes/<節點>`。上游 2026-11-02 合併的修正讓憑證 API 的權限可以縮到 `/nodes/<節點>/certificates`，但重新載入服務仍要 `/nodes/<節點>`；9.1.5 的實際行為在實機測試時確認。
- `pveum user token add` 只顯示一次 secret。實驗室：寫進 `lab/inventory.yaml`（格式見 `lab/inventory.example.yaml`）；中控台：`PUT /api/targets/{id}/credential`。不要貼進對話、commit 或 issue。

## 實驗室測試

```sh
cd backend
uv run pytest -m lab tests/test_proxmox_lab.py -s
```

前提：crx-dev 連得到節點的 8006 埠；`lab/inventory.yaml` 已填；crx-dev 已更新到最新的 main（`git log -1` 確認）。測試會換掉節點管理介面的憑證（測試用的臨時 CA 與憑證），最後回到節點自己的 `pve-ssl.pem`。中途失敗時，在節點上執行 `pvenode cert delete --restart 1` 回到預設憑證；若 `systemctl status pveproxy` 顯示 `inactive`，執行 `pvenode cert delete` 後 `systemctl start pveproxy`。

步驟：回到節點憑證 → 成功（A）→ 已回滾（B，故障注入 `postcheck_mismatch`，重傳 A）→ 回滾失敗（B，再加 `skip_rollback`）→ 推送前連不到（關閉的埠）→ 從節點憑證推送並以刪除自訂憑證回滾 → 從設備移除 → 回到節點憑證。

錄下 API 回應（做 `tests/fixtures/proxmox/` 用，M4 收尾 FX-a）：執行時加上 `CRX_LAB_RECORD=<目錄>`，再用 `uv run python scripts/desensitize_fixtures.py <目錄> <輸出目錄>` 去敏，見 `fortigate.md` 同一段。2026-12-11 錄下的回應存放在 `tests/fixtures/proxmox/`，由 `tests/test_proxmox_replay.py` 重播，涵蓋讀取、上傳、重新載入的背景工作狀態、重傳回滾、刪除自訂憑證回滾與從設備移除。

中控台實際推送前，另外要在 `deploy/.env` 設 `CRX_AGENT_DEVICE_NETWORKS=10.16.0.0/24,172.16.0.0/24` 並重建 worker（空值＝不連任何設備）。

## 已知限制

- 每次重新載入多花約 11～15 秒（等背景工作與重啟），換來不會連續兩次 HUP 打掛 pveproxy，也不會在新舊 worker 並存時做檢查。
- 不經 CertRoboX 的重新載入（例如有人同時在節點上執行 `systemctl reload pveproxy`）仍可能撞上同一個空窗，Connector 無法得知。
- 實機測試用的是專案負責人自己的帳號 Token，不是上面的 `crx@pve`；最小權限（`Sys.Audit Sys.Modify` 在 `/nodes/pve249`）是否足夠，尚未在實機確認。
- 私鑰以 PEM 經表單送出，HTTP 函式庫內部會有無法覆寫的副本（與模式 A 本機通道的限制相同）。
- 推送前是自訂憑證、而憑證庫找不到同一張時，要勾「接受無法回滾」才能推送（M4-Q15）。

## 實機測試紀錄

| 日期 | 結果 |
| --- | --- |
| 2026-12-10 11:10 | 1／8（只有「推送前連不到」通過）。inventory 的 `node` 寫 `PVE249`，實際節點名稱是 `pve249`：每個 API 呼叫都回 HTTP 596，在讀取綁定就停止，節點沒有改變 |
| 2026-12-10 11:29 | 7／8。通過：回到節點憑證、成功、已回滾（重傳 A）、回滾失敗、推送前連不到、從設備移除（回到 `pve-ssl.pem`，清理成功）、清理。失敗：第 6 步。前一步把自訂憑證刪除並重新載入後，測試馬上讀取「目前出示的憑證」，pveproxy 還沒換好，推送前檢查記下的是舊的測試憑證；回滾後節點出示 `pve-ssl.pem`，與記下的不同，所以判為回滾失敗。Connector 的回滾本身成功（`DELETE` + reload）。測試改為等 pveproxy 換好再繼續 |
| 2026-12-10 11:44 | 5／8（第 1～5 步通過）。crx-dev 用的還是合併前的測試檔（錯誤行號與 `d3382d7` 相同），測試改正沒有用上。第 6 步：測試刪除自訂憑證並重新載入（11:44:44），3 秒後推送工作的 `bind` 再重新載入（11:44:47）；第二次 HUP 送到時 pveproxy 主程序正在重啟，服務停掉（`inactive (dead)`，journal：`Failed to create reference to PID … No such process`）。之後推送後確認、回滾（`device_timeout`）、回滾確認（`unreachable`）都連不上，第 7、8 步跟著失敗。專案負責人在節點上恢復服務。Connector 改為每次重新載入都等背景工作結束再等 5 秒（見「重新載入」） |
| 2026-12-10 13:13 | 5／8，與上一次相同。crx-dev 的 `git pull` 因本機修改了 `lab/inventory.example.yaml` 而中止，跑的仍是 `d3382d7`（PR #58、#59 都沒用上），pveproxy 再次停掉，專案負責人恢復服務 |
| 2026-12-10 13:35 | 7／8（main `58fca18`）。pveproxy 沒有再停掉，第 7、8 步通過。第 6 步的回滾本身成功（約 8 秒），但推送前檢查記下的是前一張測試憑證：測試回到節點憑證時，只看到一次節點憑證就繼續，其實舊 worker 還在出示前一張；回滾後節點出示 `pve-ssl.pem`，與記下的不同，判為回滾失敗。等待改為 10 秒，測試改為連續三次都看到節點憑證才繼續 |
| 2026-12-10 15:09 | **8／8**（main `ce5d642`，330 秒）。全部通過，pveproxy 一直是 `active` |
| 2026-12-11 | **8／8**（main `394daa3`，開錄製）。錄下的 64 個回應去敏後成為 `tests/fixtures/proxmox/` |
