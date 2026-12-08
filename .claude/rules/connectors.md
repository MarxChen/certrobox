---
paths:
  - "backend/app/connectors/**"
  - "backend/app/agent/**"
  - "backend/app/probe/**"
  - "backend/tests/connectors/**"
  - "docs/connectors/**"
---

# Connector、crx-agent、TLS Probe 規則

讀寫上列路徑時載入。`app/probe` 已在 M3 建立；`app/connectors`、`app/agent` 目前不存在（**Planned**），從 M4 起才會建立。

## 分工（治理決策 D2、D3）
- crx-agent 協調推送、Precheck、Postcheck。Postcheck 是 crx-agent 工作流程的步驟，不要求每個 Connector 實作 `postcheck()`。
- Connector：每種設備一個，負責與設備溝通，以及必要的設備狀態讀回。
- TLS Probe（`app/probe`）：負責實際的 TLS 檢測。推送前後確認、檢測頁、定期掃描共用同一套。
- crx-agent 放在 `backend/app/agent`，不直接 import API 路由與資料庫，並與 `app/connectors`、`app/probe` 維持模組邊界；M5 再評估是否抽成獨立 package。
- 檢測頁與 Drift Scanner 由 worker 還是 crx-agent 執行，尚未決定（Q-31）。

## 介面尚未定案（Q-01）
- 原始設計 v5 列出的方法：precheck / upload / bind / commit / rollback / cleanup。
- Precheck 的具體介面、設備狀態讀回的方法都還沒決定。**不得自行補齊或定案介面**；實作 M4 前，先把介面草案提給專案負責人確認。

## 測試
- 每個 Connector 都要有 respx 或其他模擬測試，涵蓋：
  1. 成功換上，確認為新憑證；
  2. 推完不是新憑證 → 回滾成功；
  3. 回滾失敗；
  4. 推送前連不到。
- 實機驗收要跑三種還是四種情境，尚未決定（Q-03）。
- 模擬資料：錄下實驗室設備的真實回應，去敏後存成 `tests/fixtures/<設備>/`（Planned）。
- 實驗室整合測試加 `@pytest.mark.lab`（marker 已在 `pyproject.toml` 登記），只在手動執行時跑，例如 `uv run pytest -m lab -k fortigate`。
- 故障注入開關（例如推完故意綁回舊憑證）只能在測試環境生效。

## 設備與帳密
- 只對實驗室設備開發與測試，不連正式環境。
- 每種設備寫說明檔 `docs/connectors/<設備>.md`（Planned）：版本、使用的 API、所需權限。API 路徑要在實機驗證過才算數。
- 實驗室帳號採最小權限；帳密只放在 `lab/inventory.yaml`，由人工填寫，Claude 不讀取（見 `security.md`）。
