# NotificationBell（通知鈴）

V2-Q6 核准做法：先用既有資料，M7 通知中心完成後改接 incident。

- 頂欄圖示按鈕（quaternary + tooltip「通知」）；有未讀項目時右上角 8px `status-critical` 圓點。
- 點開為下拉面板（寬 360px、`radius-overlay`、`elevation-overlay`），兩組：
  - 推送：最近 7 天的推送失敗、已回復、回滾失敗（連到推送紀錄）。
  - 到期：緊急與已過期的憑證（連到憑證明細）。
- 每筆：狀態徽章 + 標題 + `caption` 時間；底部連到推送紀錄或憑證列表。
- 「已讀」先存在個人偏好（最後查看時間），M7 改為 incident 的處理狀態。
- 資料一律依客戶與 Site 過濾。
