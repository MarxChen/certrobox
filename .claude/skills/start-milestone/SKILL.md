---
name: start-milestone
description: 開始一個 Milestone：確認範圍、相依、待確認事項與驗收條件，提出計畫。只在使用者輸入 /start-milestone 時執行。
disable-model-invocation: true
argument-hint: "<Milestone，例如 M2>"
---

# 開始 Milestone：$ARGUMENTS

本 Skill 只讀取與規劃：不修改檔案、不切換或建立分支、不 commit。輸出計畫後停止，等專案負責人核准。

## 1. 確認參數
- 正式 Milestone 只有 M0～M8（治理決策 D1）。
- 參數是 M1a 這類實作細分或 UI Polish 時，說明它不是 Milestone，並詢問要對應到哪個 Milestone。
- 沒有參數時，詢問要開始哪個 Milestone。

## 2. 目前狀態
- 執行 `git status`、`git branch --show-current`，列出目前分支與未提交的變更。只回報，不處理。
- 讀 `docs/status.md`：這個 Milestone 與它相依的 Milestone 目前是什麼狀態。

## 3. 讀取規格
依 CLAUDE.md 的權威順序讀取：
1. `docs/decisions.md`：治理決策 D1～D8，以及與這個 Milestone 相關的章節。
2. 如果 `../certrobox-reference/` 存在：
   - `04_ROADMAP_AND_DECISIONS.md`：§3 的範圍、完成判準、相依、分支名稱；§9 的待確認事項；§10 的來源對照。
   - 04 §3「詳細」欄指向的 01、02、03 章節。
   - 原始設計 v5 的對應段落。
3. `docs/design.md` 只是 v4 匯出副本；與 v5 不同時以 v5 為準。

讀不到的資料要列出來，不可憑空補寫。開發指引 v2 Step 5 的原始提示詞全文不在可取得的資料中：請專案負責人貼上，或確認以 04 §3 的摘要為準。

## 4. 輸出計畫（繁體中文）
1. **範圍**：要做與不做的項目，並標出依據來源。
2. **相依與現況**：前置 Milestone 的狀態（依 `docs/status.md`），以及可以沿用的既有程式。
3. **待確認事項**：相關的 Q 編號，以及每一項是否卡住實作。依 D4 ③，被卡住的部分暫停，不自行決定。
4. **完成判準**：逐條列出，各自對應到哪些自動測試或手動檢查。
5. **預計變更**：要新增或修改的檔案；目前還不存在的路徑標 Planned。
6. **測試**：新增的測試；涉及多租戶、稽核、機密、Connector 時，對應的必要測試（見 `.claude/rules/`）。
7. **文件**：需要更新的 README.md、docs/、`docs/decisions.md`、`docs/status.md`。
8. **分支與 commit**：分支名稱 `feat/<milestone>`（04 §3 有記載時照用），以及 commit 拆分。

## 5. 停止
等待核准。核准後才從最新的 main 開分支，開始實作。
