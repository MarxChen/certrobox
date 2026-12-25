---
paths:
  - "backend/app/connectors/**"
  - "backend/app/agent/**"
  - "backend/app/probe/**"
  - "backend/tests/connectors/**"
  - "docs/connectors/**"
---

# Connector、crx-agent、TLS Probe 規則

讀寫上列路徑時載入。`app/probe` 已在 M3 建立；`app/agent` 與 `app/connectors/base.py` 在 M4 WP-1 建立；各設備的 Connector 已有 Proxmox VE（`app/connectors/proxmox.py`，M4 WP-5b）、FortiGate（`app/connectors/fortigate.py`，M4 WP-6 管理介面；M5 WP-3 SSL VPN、防火牆認證與 VDOM）、FortiWeb（`app/connectors/fortiweb.py`，M5 WP-2；管理介面、Server Policy、SNI）與 FortiADC（`app/connectors/fortiadc.py`，M5 WP-4；管理介面、Local Certificate Group 的成員）；Ubuntu／AlmaLinux（原 WP-3）移出 M4，等整個系統完成後再補（專案負責人 2026-12-10 決定）。

## 分工（治理決策 D2、D3）
- crx-agent 協調推送、Precheck、Postcheck。Postcheck 是 crx-agent 工作流程的步驟，不要求每個 Connector 實作 `postcheck()`。
- Connector：每種設備一個，負責與設備溝通，以及必要的設備狀態讀回。
- TLS Probe（`app/probe`）：負責實際的 TLS 檢測。推送前後確認、檢測頁、定期掃描共用同一套。
- crx-agent 放在 `backend/app/agent`，不直接 import API 路由與資料庫，並與 `app/connectors`、`app/probe` 維持模組邊界；M5 再評估是否抽成獨立 package。`tests/test_agent_boundary.py` 檢查 `app/agent`、`app/connectors` 沒有載入 API、資料庫、`app.core`、`app.vault` 等模組；需要平台設定的東西（例如位址防護）由呼叫端注入。
- 檢測由 worker 執行（M3-Q01）；指定由哪個 agent 檢測放 M5（M4-Q04）。Drift Scanner 的執行位置尚未決定（Q-31）。

## 介面（M4-Q01，2026-12-08 核准）
- `services()`、`read_binding()`（Precheck 時讀回目前綁定的物件，回滾要用）、`upload()`、`bind()`、`commit()`、`rollback()`（綁回舊物件並 commit／reload）、`cleanup()`；沒有 `postcheck()`。定義在 `app/connectors/base.py`。**不得自行增減方法**，要改先提給專案負責人確認。
- 選用方法 `inventory(target) -> DeviceInventory`（M5 WP-2b，2026-12-18 核准）：唯讀列出設備上可綁定的範圍與憑證物件，供下拉清單與「沒人使用才從設備刪除」。以 `SupportsInventory` Protocol／`inventory_of()` 判斷，設備定義要同時設 `inventory=True`；不實作的 Connector 不受影響。`detail`、`used_by` 只放名稱，不放設備回應原文。
- 每種設備另外在 `app/connectors/devices.py` 登記「設備定義」（W2-a）：參數與帳密的格式（pydantic，禁止多餘欄位、錯誤不帶輸入，機密欄位用 `SecretStr`）、預設埠、可用服務、Postcheck 設定。中控台只接受已登記的種類；新增設備不需要 migration。
- 綁定的範圍參數（M5-Q01～Q03，2026-12-15 核准）：同一台設備有多個同種服務時（例如 FortiGate 各 VDOM 的 SSL VPN、FortiWeb 的各個 Server Policy），以綁定的「範圍」區分。設備定義用 `DeviceDefinition.scopes` 登記每個服務的範圍格式（pydantic；值只能是 str／int／bool、不能有機密、管理介面服務不能有範圍）；Connector 從 `TargetInfo.scope` 讀取，方法與簽章不變。範圍建立後不能修改。
- 只連 `TargetInfo.address`（agent 已依政策檢查過的位址）。
- 錯誤一律 `ConnectorError(code)`，代碼用 `base.py` 的固定清單；`detail` 由 Connector 自己寫，不放設備回應原文、帳密或私鑰。
- 上傳不覆蓋既有物件，名稱用 `CertMaterial.object_name()`（`<憑證簡稱>-<到期日 yyyymmdd>`）。
- 帳密與私鑰是 `app.agent.secrets.Secret`，只在需要時 `reveal()`，不放進 log、例外或回傳值。

## 測試
- 每個 Connector 都要有 respx 或其他模擬測試，涵蓋：
  1. 成功換上，確認為新憑證；
  2. 推完不是新憑證 → 回滾成功；
  3. 回滾失敗；
  4. 推送前連不到。
- 實機驗收跑上面四種情境（M4-Q05 決定），設備支援從設備移除時再加一步（WP-7）；lab 測試在 `tests/test_<設備>_lab.py`。
- 模擬資料：錄下實驗室設備的真實回應，去敏後存成 `tests/fixtures/<設備>/`，以 `tests/replay_device.py` 依錄下的順序重播（M4 收尾，已有 `fortigate`、`proxmox`）。錄製用 `CRX_LAB_RECORD`（`tests/lab_recorder.py`），去敏用 `scripts/desensitize_fixtures.py`；去敏後的輸出要逐檔檢查才能放進 repo。Connector 的請求順序改變時重新錄製。
- 實驗室整合測試加 `@pytest.mark.lab`（marker 已在 `pyproject.toml` 登記），只在手動執行時跑，例如 `uv run pytest -m lab -k fortigate`。
- 故障注入開關在 agent 層（`postcheck_mismatch`、`skip_rollback`，W1-e），只有 agent 政策開啟時才接受；各 Connector 不另外實作。
- 狀態機的流程測試用 `tests/agent_fixtures.py` 的本機 TLS「設備」與假 Connector。

## 設備與帳密
- 只對實驗室設備開發與測試，不連正式環境。
- 每種設備寫說明檔 `docs/connectors/<設備>.md`（已有 `proxmox.md`、`fortigate.md`、`fortiweb.md`、`fortiadc.md`）：版本、使用的 API、所需權限。API 路徑要在實機驗證過才算數。
- 實驗室帳號採最小權限；帳密只放在 `lab/inventory.yaml`，由人工填寫，Claude 不讀取（見 `security.md`）。
