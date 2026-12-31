# FortiADC Connector

程式：`backend/app/connectors/fortiadc.py`（M5 WP-4 到 WP-4r、WP-4n）。設計與決定見 `docs/decisions.md`「M5 WP-4：FortiADC Connector」（F-1～F-10）、「M5 WP-4b」（S-1～S-11、V-1～V-6）、「M5 WP-4c」（T-1～T-10）、「M5 WP-4d」（N-1～N-10）、「M5 WP-4g」（G-1～G-7）、「M5 WP-4i」（J-1～J-7）、「M5 WP-4k」（K-1～K-9）、「M5 WP-4p」（O-1～O-9）、「M5 WP-4r」（R-1～R-12）與「M5 WP-4n」（N-1～N-14）。

> **實機驗證狀態：讀取、匯入、換群組成員、建立群組、改 Client SSL Profile 的群組、刪除已用腳本在兩台實驗室 FortiADC 確認；Connector 的完整流程已在 7.6.8 由專案負責人手動確認（2026-12-26）：換群組成員、自動建立群組、SSL Check 不符時回滾、從設備移除並換回推送前的設定。** 2026-12-25～26 在 7.6.8（build0711，10.16.0.163）與 8.0.4（build0136，10.16.0.164）跑唯讀診斷與三次寫入探測（只建立 `crx-probe-*` 測試物件，結束時全部刪除），兩台結果相同。Virtual Server → Client SSL Profile → 群組的對應在 7.6.8 的「新增綁定」畫面確認正確（2026-12-26）。VDOM 的 API 行為在 8.0.4 以兩次寫入探測確認（2026-12-26，見「VDOM」）。推送到全域的憑證群組已在 8.0.4 確認（2026-12-29，專案負責人的手動檢查）。**未實機驗證**：換管理介面憑證、憑證與群組放在 VDOM 的完整推送（M5 WP-4p）、Real Server SSL Profile 與 DNS over TLS／HTTPS 的完整推送（M5 WP-4n）、連不到時以設備設定確認的移除與 VDOM 的中繼群組（M5 WP-4s；中繼群組的 API 已用寫入探測 11 確認）、HA 叢集。自動測試用程式內的模擬 FortiADC（`backend/tests/fortiadc_fake.py`），依探測結果撰寫。

## 範圍

一個目標＝一台 FortiADC。四種服務：

| 服務 | 換的是 | 參數（綁定的 scope） | 從設備移除 |
| --- | --- | --- | --- |
| `management` | 管理介面（GUI 與 REST API）的憑證，`system_global` 的 `https-server-cert` | 無（`management_service`，推送會改變釘選的指紋） | 換回出廠 `Factory`（F-7） |
| `cert_group` | Local Certificate Group 一個成員的憑證與中繼 CA 群組（F-2） | `group`：群組名稱；`member`：成員編號；`vdom`：選填，預設 `root`（F-5），全域的群組是 `global`（J-1） | 還在使用這張憑證時，先換回推送前的設定；再於設備上沒有任何地方使用時刪除（見「從設備移除」） |
| `server_ssl` | Real Server SSL Profile 的憑證，FortiADC 連後端時出示（M5 WP-4n） | `profile`：Profile 名稱；`vdom`：選填，預設 `root`，不能是 `global` | 同 `cert_group`；推送前沒有憑證就改回空白 |
| `dns_tls` | DNS over TLS 與 DNS over HTTPS 共用的憑證（M5 WP-4n） | `vdom`：選填，預設 `root`，不能是 `global` | 同上 |

`server_ssl` 與 `dns_tls` 的細節見「直接選一張憑證的設定」。業務憑證的路徑是 Virtual Server → Client SSL Profile → Local Certificate Group → 成員 → 憑證。推送只換成員，Profile 與 Virtual Server 不動；**使用同一個群組的 Virtual Server 會全部換成新憑證**。要讓一個 Virtual Server 獨立，就為它建立自己的憑證群組（見下方）；這時會改 Profile 的群組欄位。

不支援（回 `device_unsupported`，不改設備）：

- 內建群組（`LOCAL_CERT_GROUP`、`HTTP2_CERT_GROUP`，設備不給改，F-3）：請先建立自己的群組，並在自己的 Client SSL Profile 選用它；或在新增綁定時打開「為這個 Virtual Server 建立自己的憑證群組」。
- 有第二張憑證的成員（RSA／ECDSA 雙憑證）或設了 OCSP Stapling 的成員（F-4）：OCSP 設定跟著憑證，只換憑證會對不上。
- 內建的 Real Server SSL Profile（N-4）：請先在設備上複製一份，讓 Real Server Pool 改用它。
- 沒有 DNS 憑證設定的版本（N-14）：讀取設備時不列出，其他服務不受影響。

## 目標設定

| 欄位 | 值 |
| --- | --- |
| 種類 | `fortiadc` |
| 主機 | FortiADC 的 DNS 名稱或 IP（SNI 與 Host 用這個） |
| IP | 管理位址（建議填，agent 只連這個位址） |
| 埠 | HTTPS 管理埠（預設 443） |
| 參數 | 無。WP-4b 的 `create_group` 已取消，先前存的值不再使用（T-3） |
| 帳密 | `api_token`：REST API 管理員的 Token（只能寫入，不會顯示） |
| 綁定 | `cert_group` 的 SSL Check 位址，每個使用這個群組的 Virtual Server 各填一個（例如 `www.example.com@172.16.0.163:443`，M5 WP-4m）；選了 Virtual Server 會自動帶入 IP 與埠，網域要自己補。群組有多張憑證時，網域要對應這個成員的憑證。推送前會比對，見「推送前比對 SSL Check 位址」。`dns_tls` 填 `網域@IP:853` 或 `網域@IP:443`，留空時讀回設備的設定；`server_ssl` 不能填 |

建好目標後先釘選管理介面的指紋（「讀取目前指紋」）。沒有釘選的目標，Connector 不會送出 Token（`device_trust_failed`）。

### 每個 Virtual Server 自己的憑證群組（M5 WP-4b、WP-4c、WP-4p、WP-4u）

> WP-4p 的部分（從共用群組分出、帶著成員、憑證位置）只用模擬設備測過，設備的行為已用寫入探測 7 確認（8.0.4，2026-12-30）；完整的推送、回滾與移除**還沒有實機驗證**。

新增綁定時，選到的 Virtual Server 使用下列群組，就會出現「為這個 Virtual Server 建立自己的憑證群組」開關，預設開啟（O-1）：

- 內建群組；
- `global` 的群組；
- 使用其他 Client SSL Profile 的 Virtual Server 也在使用的群組（M5 WP-4u U-3）。

多個 Virtual Server 使用同一個 Client SSL Profile 時，一個 Profile 建立一個群組，這些 Virtual Server 一起改用（M5 WP-4u，還沒有實機驗證）。開關的文字變成「為共用 Client SSL Profile 的 N 個 Virtual Server 建立憑證群組」，下面列出名稱。

開關的作用：

- **關閉**：照目前的群組換憑證，使用同一個群組的 Virtual Server 會一起換。內建群組不能換，所以不能新增綁定。
- **打開**：綁定的範圍存成要建立的群組名稱。這個名稱就是同意，不另外存欄位（T-4）；其他名稱的群組不會自動建立。手動填寫這種名稱，效果相同。

推送時依序：

1. 建立群組 `crx-<Profile 名稱>_certgrp`；開了 VDOM 時是 `crx-<Profile 名稱>_<VDOM>_certgrp`，一律建在 Virtual Server 所在的 VDOM，憑證放在 Global 時也一樣（O-6、M5 WP-4r R-1）。名稱超過 63 字（沒開 VDOM 時 35 字）或含其他字元時，截短 Profile 名稱並加識別碼，`_<VDOM>_certgrp` 一定完整。WP-4r 之前建立的群組（`crx-<Profile 名稱>-<VDOM>_certgrp` 或不含 VDOM）不改名，照常使用。
2. 放入成員。原本是內建群組時只有新憑證（成員 1，設為預設）。原本是其他群組時帶著同樣的成員、編號與預設憑證，只把選到的那個成員換成新憑證，其他網域不會失去憑證（O-3）。
3. 把 Profile 的 `local_certificate_group` 改成這個群組。只改這一個欄位；到這一步之前，對外的憑證都不變。原本的群組與使用它的其他 Virtual Server 不受影響。

- 只列出有 Virtual Server 使用的 Profile。
- 使用同一個 Profile 的 Virtual Server 一定一起換，因為群組設在 Profile。要讓其中一個使用不同的憑證，請在設備上複製一份 Profile 給它使用。CertRoboX 不複製 Profile，也不改 Virtual Server（取代 WP-4p O-4 的「共用時不建立」）。
- 之後才在設備上改用這個 Profile 的 Virtual Server 也會使用同一張憑證；重新讀取設備後出現在清單，可以補上它的 SSL Check 位址。
- 超過 100 個 Virtual Server 使用同一個 Profile 時不建立（`too_many_servers`），因為無法列出全部受影響的 Virtual Server。
- 原本的群組有雙憑證或 OCSP Stapling 的成員時不建立。
- 帶過來的憑證不會自動更新：之後要由 CertRoboX 更新的，請各自新增綁定。
- 加一張憑證（SNI）也可以同時建立群組：新群組有原本的成員，再加上新的一張。原本是內建群組時不行，先推送第一張再加。
- **回滾**：Profile 改回推送前的群組（內建或共用的都一樣），再刪掉建立的群組（O-5）。設備上有人把 Profile 改到第三個群組時不動它。群組仍被某個 Profile 使用時不刪。
- 第一次推送成功後，之後的推送就是一般的換成員。有人在設備上把 Profile 改到別的群組，而建立的群組沒有 Profile 使用時，下次推送會重新建立並改用它。
- 對外已經是同一張憑證時，仍然會建立群組，不會因為憑證相同就提早結束。
- 建立或刪除群組後，crx-agent 會重新讀取設備，畫面上的清單隨即更新。
- 內建的 Client SSL Profile 不修改也不複製（S-7）：請在設備上複製一份，讓 Virtual Server 改用複製的那一份。
- 已有同名群組、沒有 Profile 使用，而且裡面除了要帶過來的，全是 CertRoboX 匯入的憑證時，視為上次中斷留下的，刪除重建；裡面有其他憑證就拒絕（`device_rejected`），不改設備。

現有的共用綁定不會自動轉換：對共用群組裡的 Virtual Server 新增綁定並保持開關開啟，推送成功後它就離開共用群組。最後一個離開後，再刪除原本的綁定。

### 憑證放在哪裡（M5 WP-4p O-7～O-9）

開了 VDOM 時，新增綁定可以選「憑證放在」：

| | 這個 VDOM（預設） | Global（所有 VDOM 共用） |
| --- | --- | --- |
| 誰能使用 | 只有這個 VDOM | 每個 VDOM，包括私鑰 |
| 同一張憑證給多個 VDOM | 每個 VDOM 各一份 | 只有一份 |
| 設備上的名稱（M5 WP-4s） | `www_804-vd1_20270304` | `g_www-20270304` |
| 清理與移除 | 只看這個 VDOM | 先確認每個 VDOM 都沒有使用 |

- 中繼 CA 跟著憑證放在同一個地方。中繼群組跟著憑證群組：VDOM 的憑證群組使用 VDOM 的中繼群組，裡面可以是 Global 的中繼 CA（S-6，寫入探測 11）。管理介面與全域的憑證群組不能使用 VDOM 的物件，中繼群組在 Global。名稱都看得出位置（見「中繼的名稱」）。
- 憑證群組不跟著憑證：一律在 Virtual Server 所在的 VDOM，只有這個 VDOM 看得到；它可以放 Global 的憑證。所以選 Global 時，在 Global 看不到憑證群組（專案負責人 2026-12-30 選定）。
- 沿用 `global` 的共用群組時固定是 Global，因為全域群組只能放全域的憑證；沒有開 VDOM 時不顯示。
- 存在綁定的 `shared_store`（migration `0025`），建立後不能改；要換位置請刪除綁定再新增（O-9）。
- 設備上已有的物件不改名。同一張憑證以舊名稱存在時沿用它，下次推送新版本才用新名稱。

### 從設備移除（`cert_group`，M5 WP-4c；`server_ssl`、`dns_tls` 相同，M5 WP-4n）

刪除綁定時可勾選「也從設備移除這張憑證」，預設不勾。移除工作依設備當時的狀態決定：

| 綁定的位置目前使用 | 做法 |
| --- | --- |
| CertRoboX 推送的憑證 | 先換回推送前的設定並確認，再刪除憑證（T-5） |
| CertRoboX 在群組新增的成員（SNI，WP-4k） | 只刪除這個成員，再刪除憑證（K-7） |
| 其他憑證（有人在設備上改過） | 不改回去；設備上沒有任何地方使用時才刪除憑證（T-6） |

- 換回什麼：這個綁定最近一次「推送前不是 CertRoboX 憑證」的推送所記錄的憑證與中繼群組。續期推送不影響。
- 群組是推送時建立的：Client SSL Profile 改回推送前的群組（內建或共用的），再刪除建立的群組（O-5）。網站會改用那個群組現在的憑證。
- 建立的群組裡有推送前的群組沒有的憑證時（之後加的 SNI），整個移除不執行、不改設備（`device_rejected`）：改回去會讓那些網域失去憑證。請先移除那些憑證（由 CertRoboX 推送的，刪除它們的綁定），或只刪除這個綁定。移除的正是加進去的那一張時，只刪除那個成員，群組留著。
- 推送前的群組已不在設備上時，不改設備（`device_rejected`）。
- 推送前的憑證已不在設備上：不改設備，回 `remove_previous_gone`，綁定保留（T-7）。
- 有 SSL Check 位址時，確認新憑證不再出現（T-8）；換回的群組現在用的就是同一張時，出示它是正確的。沒有位址時讀回設備設定確認，結果是「已寫入，設備設定已確認」。
- **移除後連不到 SSL Check 位址**（M5 WP-4s）：Virtual Server 開著「Client SNI Required」，群組又沒有這個網域的憑證時，設備會拒絕 TLS 連線。這時讀回設備設定：已換回推送前的設定就算移除完成，結果是「已寫入，設備設定已確認」，並繼續刪除憑證（S-1）。設備拒絕握手時不再重試（S-2）；沒有回應的位址照舊重試到時間結束。設定沒有換回，或位址仍出示這張憑證時，結果是「無法確認」，不刪除憑證，綁定保留（S-3）。
- 換回的憑證可能已經過期：平台不知道它的到期日，畫面會提醒（T-9）。
- 設備上其他地方或其他綁定還在使用的憑證會保留。移除不會回滾。

### 注意：出廠管理憑證每台都一樣

兩台實驗室 FortiADC（不同版本）的 `Factory` 憑證 SHA-256 都是 `C4:C7:64:87:…:90:27:EB:3C:62`，表示它們共用同一把私鑰。只釘選出廠憑證時：

- 比對指紋**分不出是哪一台 FortiADC**；
- 拿到這把私鑰的人可以冒充設備，收到 Token。

正式環境請先在 FortiADC 手動換掉管理介面憑證，釘選新的指紋，再把 Token 交給平台。

### 管理介面換了憑證（M5 WP-4t）

釘選過的目標，設備改出示別張憑證時，下一個工作會自動改釘新的指紋並繼續，寫稽核並顯示在通知鈴。能攔截中控台與設備之間連線的人因此可以冒充設備並收到 Token（專案負責人 2026-12-31 已知道這個風險後決定）。降低風險的做法：

- 管理員的 Trusted Hosts 只填中控台；
- 管理網段獨立，不和使用者或伺服器共用；
- Token 用最小權限的管理員；
- 收到「管理介面憑證已變更」而不是自己換的，立即檢查設備並更換 Token。

## 認證與權限

- System > Administrator > Create New > **REST API Admin**，建立專用帳號（例如 `crx`）。
- **Global Admin = Yes**：管理介面憑證與 VDOM 是全域設定（F-1）。
- **Trusted Hosts** 只填 crx-agent 連到 FortiADC 的位址。
- Token 只在建立時顯示一次；以標頭 `APITOKEN: <Token>` 送出（`Authorization: Bearer` 會被拒，HTTP 401），只送到已釘選的管理憑證；只經 `app/vault` 加密保存，不寫 log、例外、稽核與結果。

## 使用的 API

路徑都是 `/api/<資源>`；`?mkey=` 指定物件，`?pkey=` 指定子項目的上層，`?vdom=` 指定 VDOM。**錯誤常以 HTTP 200 加負數的 `payload` 回傳**，每個回應都會檢查：-15 名稱已存在、-23 使用中、-37 沒有權限，其他只記代碼。寫入成功是 `payload: 0`。

狀態：**已驗證**＝唯讀診斷；**寫入探測**＝實際寫入並刪除過；**文件**＝未實機驗證。

### 讀取

| 呼叫 | 用途 | 狀態 |
| --- | --- | --- |
| `GET system_ha/status` | `local_state`（單機是 `Standalone`），HA 保護用 | 已驗證（單機） |
| `GET system_global` | `https-server-cert`、`default-intermediate-ca-group`、`vdom-admin` | 已驗證 |
| `GET system_vdom` | VDOM 清單（只有開啟 VDOM 時才讀） | 已驗證 |
| `GET system_certificate_local` | `mkey`、`comments`、`sn`、`fingerprint`（SHA-1）、`pin-sha256`（公鑰的 SHA-256）；沒有 PEM、沒有憑證的 SHA-256，也沒有參照數 | 已驗證 |
| `GET system_certificate_intermediate_ca`、`..._group`、`..._group_child_group_member?pkey=` | 中繼 CA 與群組（中繼 CA 沒有註解欄位） | 已驗證、寫入探測 |
| `GET system_certificate_local_cert_group`、`..._child_group_member?pkey=` | 群組與成員：`local_cert`、`intermediate_cag`、`extra_local_cert`、`OCSP_stapling`、`_noneditable` | 已驗證 |
| `GET load_balance_client_ssl_profile` | `local_certificate_group`、`_noneditable`（內建的 Profile）、`client_sni_required`（`enable`／`disable`，M5 WP-4l） | 已驗證（`client_sni_required` 在 7.6.8 只看過 `disable`） |
| `GET load_balance_virtual_server` | 使用群組的 Virtual Server。取名稱含 `ssl`、值是某個 Client SSL Profile 名稱的欄位 | 已驗證（7.6.8；欄位名稱沒有記錄） |
| `GET load_balance_real_server_ssl_profile` | `local_cert`、`_noneditable`（內建的 Profile）；每個 VDOM 各有一份 | 已驗證 |
| `GET load_balance_pool`、`load_balance_pool_child_pool_member?pkey=` | 哪些 Real Server Pool 使用 Profile，再從 `load_balance_virtual_server` 找到 Virtual Server。以欄位的值比對，只供顯示 | 已驗證（欄位 `rs_profile`） |
| `GET global_dns_server_general`（7.6.8）、`global_dns_server_security`（8.0.4） | `certificate`、`dot_status`、`dot_port`、`dohs_status`、`dohs_port`。用第一個有 `certificate` 欄位的 | 已驗證 |
| 上列憑證、中繼、群組與 Profile 的清單，不帶 `?vdom=` | 開啟 VDOM 時的全域物件（V-2、G-1） | 寫入探測（Profile 除外） |

### 寫入

| 步驟 | 呼叫 | 狀態 |
| --- | --- | --- |
| `upload` 中繼 | `POST upload/certificate_intmed_ca?vdom=`，multipart：`mkey`、`vdom`、`passwd`（空），檔案 `cert`。名稱 `<憑證名稱>_chainca`（見下方「中繼的名稱」）；已有而且是同一張就沿用 | 寫入探測 |
| `upload` 群組 | `POST system_certificate_intermediate_ca_group` `{"mkey"}`；成員 `POST ..._child_group_member?pkey=` `{"intmed_ca"}`。名稱 `<憑證名稱>_chaincagrp`，每張憑證一個 | 寫入探測 |
| `upload` 憑證 | `POST upload/certificate_local?vdom=`，multipart：`type=CertKey`、`mkey`、`passwd`、`vdom`，檔案 `cert`、`key`。私鑰以 PKCS#8、隨機一次性密碼加密 | 寫入探測 |
| `upload` 標記 | `PUT system_certificate_local?mkey=` `{"comments": "Managed by CertRoboX"}`（F-9）。標記失敗就刪掉剛匯入的憑證，否則之後同名會一直被擋 | 寫入探測 |
| `bind`／`rollback`（成員） | `PUT system_certificate_local_cert_group_child_group_member?pkey=&mkey=` `{"local_cert", "intermediate_cag"}`，憑證與中繼群組在同一個請求換；之後重新讀取確認 | 寫入探測 |
| `bind`（建立群組） | `POST system_certificate_local_cert_group` `{"mkey"}`；成員 `POST ..._child_group_member?pkey=` `{"local_cert", "intermediate_cag", "default"}`，第一個成員的編號是 1；有多個成員時另外指定編號 `mkey`，預設的那一個最後建立，過程中的 -154 不是失敗；`PUT load_balance_client_ssl_profile?mkey=` `{"local_certificate_group"}`，其他欄位不變。之後重新讀取確認；中途失敗就刪掉建立的群組 | 寫入探測 |
| `rollback`（建立群組；從設備移除也用它） | 讀兩個群組的成員，有推送前的群組沒有的憑證就拒絕；`PUT load_balance_client_ssl_profile?mkey=` 改回推送前的群組，再 `DELETE` 成員與群組 | 寫入探測 |
| `bind`（加一張憑證，WP-4k） | `POST ..._child_group_member?pkey=` `{"mkey", "local_cert", "intermediate_cag", "default": "disable"}`，之後重新讀取確認；-154 不是失敗 | 寫入探測（8.0.4） |
| `rollback`（加一張憑證；從設備移除也用它） | `DELETE ..._child_group_member?pkey=&mkey=`，之後重新讀取確認；-154 不是失敗 | 寫入探測（8.0.4） |
| `bind`／`rollback`（`server_ssl`） | `PUT load_balance_real_server_ssl_profile?mkey=` `{"local_cert"}`，空字串是沒有憑證；之後重新讀取確認 | 寫入探測 |
| `bind`／`rollback`（`dns_tls`） | `PUT global_dns_server_general?mkey=-1`（7.6.8）、`PUT global_dns_server_security?mkey=-1`（8.0.4）`{"certificate"}`；沒有 `mkey` 或是空的回 HTTP 400。之後重新讀取確認 | 寫入探測 |
| `bind`／`rollback`（管理介面） | `PUT system_global` `{"https-server-cert", "default-intermediate-ca-group"}` | **文件**；同一個呼叫寫入主機名稱已用寫入探測確認，不需要 `mkey`（2026-12-31） |
| `commit` | —（設定即時生效） | |
| `cleanup` | `DELETE system_certificate_local?mkey=`，再刪這些憑證名稱對應的群組與中繼 CA，以及沒人使用的舊名稱（`crx-<16 碼>_chaincagrp`、`crx-ca-…`）。群組裡有其他中繼 CA 時不刪。使用中的物件設備會拒絕刪除（-23） | 寫入探測 |

- 憑證名稱 `<憑證簡稱>-<到期日 yyyymmdd>`，最長 35 字（手冊的上限）；太長時截短簡稱，保留日期。開了 VDOM 時，Global 的是 `g_<憑證簡稱>-<到期日>`，VDOM 的是 `<憑證簡稱>_<VDOM>_<到期日>`，最長 63 字；仍放不下時截短簡稱並在後面加 4 碼識別碼（M5 WP-4s）。同名物件只有「有標記而且是同一張憑證」（序號、SHA-1、公鑰 SHA-256 都相同）才沿用，否則拒絕，不覆蓋。
- **中繼的名稱**（M5 WP-4d）跟著憑證，方便在設備上對照：群組 `<憑證名稱>_chaincagrp`、中繼 CA `<憑證名稱>_chainca`；有多張中繼時是 `_chainca1`、`_chainca2`，從簽發這張憑證的那一張開始。FortiADC 的名稱最長 35 字，群組建立後不能改名（[文件](https://docs.fortinet.com/document/fortiadc/6.1.1/handbook/552876)），所以：
  1. 憑證名稱在 24 字以內：照用，例如 `www-20270110_chaincagrp`。
  2. 較長：年份改兩位數，例如 `crx-renewal-certs-270110_chaincagrp`。
  3. 仍放不下：截短簡稱並加 4 碼識別碼，例如 `wp5-aia-crx-e408-270202_chaincagrp`。

  開了 VDOM 時，名稱標出位置（M5 WP-4r），最長 63 字，一般不必截短：

  | 憑證群組在 | 憑證放在 | 中繼群組 | 中繼 CA |
  | --- | --- | --- | --- |
  | VDOM `804-vd1` | 同一個 VDOM | `www-20270304_804-vd1_chaincagrp` | `www-20270304_804-vd1_chainca` |
  | VDOM `804-vd1` | Global | `www-20270304_804-vd1_chaincagrp` | `g_www-20270304_chainca` |
  | Global（或管理介面） | Global | `g_www-20270304_chaincagrp` | `g_www-20270304_chainca` |

  同一張中繼會以不同名稱出現多次。同名的群組裡已經是同一組中繼時直接沿用，不看中繼叫什麼。名稱已被別的內容使用時（鏈換過、有人手動建立，或別的 VDOM 已使用），不覆蓋，改用依內容命名的舊格式。WP-4s 之前建立的物件不改名：同一張憑證再推送時沿用，清理與移除時新舊名稱都認得；續期後的新憑證用新名稱。
- **名稱長度**（只在 8.0.4 開 VDOM 時探測，2026-12-31）：憑證群組與中繼群組最長 63 字，超過的部分設備直接切掉，不回錯誤（寫入探測 8）；憑證與中繼 CA 64 字仍完整保留，在 Global 與 VDOM 都一樣（寫入探測 11）。手冊寫憑證名稱 35 字，所以沒開 VDOM 時仍照 35 字。
- 換管理介面憑證後，HTTPS 服務可能重啟。做法同 FortiWeb：先等 10 秒，再每 2 秒讀一次設定，連續兩次讀得到才往下，最多再等 90 秒，逾時回 `device_timeout`；連不上而什麼都還沒送出時，同樣在 90 秒內重試。

## 憑證身分的判斷

設備不回報憑證的 SHA-256，所以：

- `cert_group` 讀回的指紋留空，由 agent 的 TLS 確認（SSL Check 位址）判斷實際出示的憑證。沒有填 SSL Check 位址時，讀回成員設定確認指向新物件，結果是「已寫入，設備設定已確認」（WP-3b B-2）。
- `management` 的指紋取自已釘選連線上設備出示的憑證。
- 從設備移除後，清理要連到已換回 `Factory` 的管理介面。推送前就是 `Factory` 時用當時看到的指紋；否則只有在設備（經釘選的連線）回報 `Factory` 的公鑰與實驗室看到的出廠憑證相同時，才多信任那一張已知的出廠憑證。都不符合時，改以移除後管理介面出示的憑證為準（M5 WP-4t）；連那張也看不到時，清理會停下並警告 `cleanup_failed`，物件留在設備上，下次清理再刪。
- 除了 `management`，`read_binding` 把設備回報的序號、SHA-1、公鑰 SHA-256 放在 `details`（`serial`、`sha1`、`public_key`；M5 WP-4t）。推送紀錄與稽核用它們記下推送前後設備上的憑證；強制推送三項都要和新憑證相同才算完成。

## 推送前比對 SSL Check 位址（M5 WP-4e）

SSL Check 填到別的 Virtual Server 時，新憑證其實換成功了，推送後的確認卻看不到，結果整個回滾。所以推送前先用設備當下的設定比對，不對就停下，不改設備。只適用 `cert_group`。多個 Virtual Server 共用憑證時照樣比對並記下結果，但不停下（M5 WP-4u，見下一節）：

| SSL Check 的 IP 與埠 | 位址出示的憑證 | 結果 |
| --- | --- | --- |
| 是使用這個群組的 Virtual Server | 不影響 | 照常推送 |
| 不是 | 這個群組目前的憑證（出廠憑證除外） | 照常推送，加註警告 `confirm_other_address`（經過 NAT 或負載平衡，或同一張憑證的另一個 Virtual Server） |
| 不是 | 出廠憑證 `Factory`、別的憑證，或連不到 | `failed_unchanged`，代碼 `confirm_wrong_address`，步驟寫出設備上的位址 |

- 位址來自 `GET load_balance_virtual_server` 的 `address`（`addr-type` 是 `ipv6` 時用 `address6`）與 `port`。7.6.8 回報的 `port` 尾端有一個空白，例如 `443 `；最多 8 個，可以是範圍，例如 `80-90 100`（[文件](https://docs.fortinet.com/document/fortiadc/7.6.4/administration-guide/970956)）。IPv6 與多個埠沒有在實機看過。
- 憑證以公鑰比對：設備回報的 `pin-sha256`，與位址出示的憑證自行計算的值。群組有多張憑證（SNI）時，出示其中任何一張都算。
- 每台 FortiADC 的 `Factory` 都是同一張憑證，出示它不能證明位址正確，所以位址不符時一樣停下（M5 WP-4h）。真的經過 NAT、群組又還在用 `Factory` 時，第一次推送先把 SSL Check 位址清空（改在推送後讀回設備的設定），推送成功後再填回位址。
- 沒有 Virtual Server 使用這個群組，或有 Virtual Server 沒有回報位址時，只比對憑證（不符時 `confirm_wrong_certificate`）。
- 讀不到清單時照常推送，加註 `confirm_not_compared`；推送後的確認與回滾不變。
- 開啟 VDOM 時，這一步會讀每個 VDOM 的清單，只讀取。
- **缺網域**（M5 WP-4r）：位址只有 IP 時，檢查不會送出 SNI。Virtual Server 開著「Client SNI Required」又連不到這個位址時停下，不改設備，代碼 `confirm_needs_name`，步驟列出位址。連得到就照常推送；位址清空也照舊，推送後讀回設備的設定。新增與修改綁定的表單會自動帶入 `憑證的網域@IP:埠`；位址沒有網域時提醒。

## 每個 Virtual Server 各自 SSL Check（M5 WP-4m）

使用同一個憑證群組的 Virtual Server 出示同一張憑證，但各在自己的 IP 與埠。綁定對每個 Virtual Server 各存一個 SSL Check 位址、上次的狀態與偵測到的憑證（資料表 `binding_check`，migration `0023`）。清空的不檢查；全部清空時和以前一樣，推送後讀回設備的設定。

推送前比對（上一節）對每個位址各做一次，而且要對到自己的 Virtual Server：

- 填到同一個群組的另一個 Virtual Server 也算填錯（`confirm_wrong_address`），即使兩個出示同一張憑證。步驟寫出是哪一個。
- 設備上已經不使用這個群組的 Virtual Server 不再檢查，加註 `confirm_server_gone`。

**共用憑證時 SSL Check 只供參考**（M5 WP-4u，專案負責人 2026-12-31 決定；取代 WP-4m 的「至少一個確認成功才保留」）。設備的清單顯示不只一個 Virtual Server 使用這個群組時，規則與強制推送相同；讀不到清單時，依綁定有幾個 Virtual Server 的位址判斷：

| 階段 | 做法 |
| --- | --- |
| 推送前 | 先連到設備並讀出目前使用的憑證，連不到、登入失敗或讀不到就停止。位址填錯、缺網域、網域不符只記在步驟，不擋下推送 |
| 推送後 | 從設備再讀一次。序號、SHA-1 與公鑰 SHA-256 都和新憑證相同才算完成；不同就回滾，設備沒有提供時是「無法確認」 |
| SSL Check 都通過 | `success` 成功。推送前後都連不到的加註 `confirm_server_unreachable` |
| SSL Check 有的沒通過 | `written_unconfirmed`，代碼 `binding_verified`（畫面是「已寫入，設備設定已確認」），警告 `shared_check_failed` 並標示是哪一個。保留新憑證，不回滾 |

- 代價：新憑證本身有問題時，CertRoboX 不會因為 SSL Check 失敗而換回，要看警告並自己測試網站。
- 這種結果不列在通知鈴；綁定清單上，每個 Virtual Server 仍顯示自己的 SSL Check 狀態。
- 只有一個 Virtual Server 使用時不變：SSL Check 失敗會停下或回滾，要忽略就打開「強制推送」。
- `partly_confirmed`（部分成功）只剩 WP-4u 之前的推送紀錄會出現。

- 從設備移除時，也逐一確認新憑證不再出現。連不到的加註警告。有一個還在出示時，結果是未確認，綁定保留；移除後才連不到，或全部都連不到時，以讀回設備設定確認（M5 WP-4s，見「從設備移除」）。
- 升級時，綁定原有的位址移到 IP 與埠相符的 Virtual Server（依上次讀取設備的結果；群組只有一個 Virtual Server 時就是它）。對不出來的留在綁定上，照以前的方式只檢查那一個位址，直到編輯綁定、改填各自的位址。

## 讀取設備的群組成員（F-6）

`inventory()` 只用 GET，先做 HA 保護：列出每個 Local Certificate Group 的成員、目前的憑證、使用這個群組的 Virtual Server，以及憑證被哪些成員或管理介面（`HTTPS Server Cert`）使用。開啟 VDOM 時逐一讀每個 VDOM，使用者名稱前面加上 `<VDOM>: `。全域的群組只列一次，範圍的 `vdom` 是 `global`；`used_by`、`details.addresses` 與 `details.profile` 包含所有 VDOM 的（`profile` 也加上 `<VDOM>: `，J-1、J-3、J-4）。

`unsupported`：`built_in`（內建群組）、`multiple_certificates`（第二張憑證）、`ocsp_stapling`、`too_many_servers`（超過 100 個 Virtual Server 使用同一個 Client SSL Profile，不能建立群組，M5 WP-4u）。WP-4u 之前讀取的清單可能還有 `shared_profile`，重新讀取設備後就會消失。

另外列出推送可以建立的群組（一律列出，要不要用由新增綁定的開關決定），每個會帶過去的成員一項：`details.replaced_group` 是 Profile 目前使用的群組，`details.certificate` 是那個成員目前的憑證（內建群組是目前的預設憑證）。

`details.addresses` 是使用這個群組的 Virtual Server 位址，順序與 `used_by` 相同，以 `;` 分隔，例如 `172.16.0.63:443;172.16.0.64:80-90 100`；讀不到位址的留空，超過 8000 字時截斷並以 `...` 結尾（M5 WP-4u 之前是 200 字，約 12 個 Virtual Server）。`used_by` 最多 100 個。`details.public_key` 是憑證公鑰的 SHA-256；憑證是 `Factory` 時另有 `details.factory_key`（值固定 `1`，M5 WP-4h）。這些用在 SSL Check 位址的帶入、提醒與推送前比對（M5 WP-4e）。

設備沒有參照數，所以「沒人使用才刪除」依上面讀到的使用者判斷；清單看不到的使用，由設備拒絕刪除（-23）擋下。

一個群組被多個 Client SSL Profile 使用時，另有 `details.server_profiles`：每個 Virtual Server 的 Profile，順序與 `used_by` 相同，以 `;` 分隔（M5 WP-4j）。

`details.client_sni` 是每個 Virtual Server 的 Client SSL Profile 有沒有要求用戶端送出 SNI（「Client SNI Required」），寫法同上，例如 `disable;enable`；設備沒有回報的留空（M5 WP-4l）。

新增綁定的畫面以 Virtual Server 為起點（M5 WP-4b）：從 `used_by` 找出 Virtual Server，選了以後帶出 `details` 的 `profile`（Client SSL Profile）、群組、成員與使用中憑證。畫面用階梯圖列出這五層。沒有 Virtual Server 使用的群組不在這個清單；打開「手動填寫群組與成員編號」後，改填群組與成員，不必選 Virtual Server。

### 畫面以 Virtual Server 為主（M5 WP-4j）

- 服務 `cert_group` 在畫面上的名稱是「Virtual Server」。綁定存的仍是群組與成員，因為設備換憑證的地方就是那裡。
- 推送目標頁的「設備上使用憑證的服務」有兩張表。下面一張列出 DNS over TLS/HTTPS 的設定（兩個服務有沒有開、埠號）與自己建立的 Real Server SSL Profile（經由哪些 Virtual Server 使用），各自的使用中憑證與狀態（M5 WP-4n2）。DNS over TLS 與 DNS over HTTPS 都沒開時，狀態是「要先在設備開啟」。
- 上面一張一個 Virtual Server 一列，欄位是 Virtual Server、Virtual Server IP、SSL Profile、SNI、VDOM、憑證群組、成員編號、憑證、狀態；群組有多張憑證（SNI）時每張一列。沒有被 Virtual Server 使用的群組不列出（P-2、P-3、Q-4）。
- VDOM 一律是 Virtual Server 所在的 VDOM。內部的 `global` 只在手動填寫群組時才需要輸入，其他地方都不顯示（P-5、P-6）。
- 綁定清單一個 Virtual Server 一列，服務欄第一行寫 `Virtual Server`、第二行寫 `(名稱)`（M5 WP-4q T-4），後面是 Virtual Server IP、SSL Profile、SNI、VDOM、憑證群組、憑證與自己的 SSL Check 狀態；群組有多張憑證（SNI）時每張一列（P-4、M5 WP-4l Q-1～Q-3、M5 WP-4m R-1）。推送目標頁與憑證明細頁相同。內容來自上次讀取設備；還沒讀過時，括號內是憑證群組，下面一行寫「讀取設備後顯示」。
- SSL Profile 欄第一行寫 `Client SSL`、第二行寫名稱（M5 WP-4q T-4，取代 R-2 的括號）；Real Server SSL Profile 的第一行寫 `Server SSL`（M5 WP-4n N-7）。
- 拓撲圖一個 Virtual Server 一張卡片，列出它的每張憑證；群組有兩張以上的憑證時標示「Multi-Cert」，啟用「Client SNI Required」時標示「SNI」（M5 WP-4q T-1～T-3，名稱依 M5 WP-4q2）。
- 每列都有推送、SSL Check、編輯、刪除。SSL Check 只檢查那一個 Virtual Server；推送、換憑證與刪除會影響共用憑證的每一個，對話框會列出來（R-4）。
- SNI 欄是「Client SNI Required」的設定。停用只代表不強制用戶端送出網域名稱，不代表設備不會依網域選憑證（Q-3）。
- 使用同一個群組的 Virtual Server 共用設備上的同一張憑證，所以共用一個綁定；要各自獨立時，為它建立自己的憑證群組（M5 WP-4p）。新增綁定選到已經綁定的 Virtual Server 時，表單帶出那個綁定的憑證與 SSL Check 位址，儲存時修改它（P-7）。
- 新增與修改綁定的表單只顯示一個 Virtual Server 的位置與 SSL Check 位址（選到的，或按「編輯」的那一列）。共用同一張憑證的其他 Virtual Server 列出名稱，位址按「顯示 SSL Check 位址」才展開；和設備不同時自動展開（M5 WP-4m2）。
- 使用中的憑證是 CertRoboX 管理的，就自動選好，並顯示 CertRoboX 的名稱與版本，設備上的名稱放在後面（P-8）。比對用 `details.public_key`；續簽沿用同一把私鑰時，再用設備上名稱的到期日分辨版本。只比對這個組織、使用者有權限讀取，而且這個 Site 能用的憑證；同一把公鑰對到多張憑證時不猜，維持設備上的名稱。

## SNI

FortiADC 沒有獨立的 SNI 設定：在一個 Local Certificate Group 放多張憑證，設備依用戶端送來的主機名稱選用。

1. 每個網域在群組裡有一個成員，其中一個是 Default。
2. Client SSL Profile 選這個群組，Virtual Server 選這個 Profile。「Client SNI Required」開啟後，會要求用戶端一定要送主機名稱。
3. 在 CertRoboX 每個成員建一個綁定，SSL Check 位址填該成員的網域，例如 `api.example.com@172.16.0.163:443`。

### 由 CertRoboX 加一張憑證（M5 WP-4k）

> 新增成員、推送與移除已在 8.0.4 實機確認（2026-12-29 18:12，專案負責人的手動檢查）；7.6.8 尚未驗證。

新增綁定選好 Virtual Server 後，打開「SNI-加一張其他網域憑證」。預設關閉，也就是更換使用中的憑證（K-1）。

- **推送**：在群組新增一個成員，編號在新增綁定時取最小的空號。原本的成員與預設憑證都不變（K-3）。之後再推送（續期、換憑證）只更換這個成員。
- **編號被用掉**：成員使用的不是這個綁定推送過的憑證時停下，不覆蓋，代碼 `entry_taken`（K-3）。Connector 在寫入前再確認一次。
- **-154**：群組沒有預設憑證時設備回 -154，但成員已經加入。Connector 重新讀取群組，看到成員才算成功（K-4）。回覆遺失時也一樣。
- **SSL Check 位址要有新憑證的網域**（K-5），否則確認到的是別張憑證。表單自動帶入憑證的第一個網域；只有萬用字元網域時由使用者填寫。儲存時檢查（422 `binding_confirm_name`），推送前再檢查一次（`confirm_name_not_covered`）。
- **網域已經有憑證**：推送前用這個網域連線，出示的是群組裡另一張也涵蓋這個網域的憑證時停下（`confirm_name_taken`），因為設備不會選到新的那一張（K-6）。連不到或沒有填位址時不檢查。
- **回滾與從設備移除**：只刪除 CertRoboX 新增的成員，再刪除憑證；其他成員不動。成員已經被改用別的憑證時不動它（K-7）。
- 使用同一個群組的 Virtual Server 都會多這一張，各自 SSL Check；結果的判斷與換憑證相同（WP-4m、WP-4u）。
- 清單每張憑證一列，群組的預設憑證另外標示（K-8）。
- 修改綁定可以換這個成員的憑證，不能把「加一張」改成「更換」；要改請刪除再新增（K-9）。
- 群組要在上次讀取設備的清單裡，手動填寫的位置不提供這個開關（422 `binding_entry_list_unknown`）。內建群組不能加，取代內建群組的新群組也要等推送過才能加；取代其他群組的新群組可以（WP-4p）。

設備的行為（2026-12-29 寫入探測，8.0.4，「Client SNI Required」停用）：

- 不需要開啟任何 SNI 設定，設備就會依網域選憑證。
- 沒有 SAN 的憑證比對 CN；有 SAN 的憑證，CN 與 SAN 都比對得到。不分大小寫；萬用字元只涵蓋一層。
- 沒有相符的網域，或用戶端沒有送主機名稱時，出示預設憑證；群組沒有指定預設時是第一個成員。
- 兩張憑證有相同的網域時，出示的是編號較小的那一張（只測過一組）。
- 新成員取最小的空號，也可以指定編號。同一張憑證加兩次會被拒絕（-156），第二個預設憑證也會被拒絕（-155）。
- 群組沒有指定預設憑證時，新增成員會回 -154，但成員已經加入。

## 直接選一張憑證的設定（M5 WP-4n）

> Real Server SSL Profile 的寫入（換憑證、改回空白、VDOM 的 Profile 使用 Global 的憑證、使用中的憑證不能刪除）已用寫入探測在 7.6.8 與 8.0.4 確認（2026-12-31 09:33）；DNS 憑證的寫入也是（2026-12-31 11:17）。**完整的推送還沒有實機驗證。**

這兩種設定不經過憑證群組，自己選一張憑證。推送只改「選哪一張憑證」這個欄位，之後重新讀取確認；失敗時改回推送前的憑證，原本沒有憑證就改回空白（N-2）。

### Real Server SSL Profile

- 用途：後端要求用戶端憑證（mTLS）時，FortiADC 對後端出示這張憑證。這是依 TLS 的運作方式判斷，[7.4.6 手冊](https://docs.fortinet.com/document/fortiadc/7.4.6/handbook/82814/configuring-real-server-ssl-profiles)的寫法不完全一致，待實機確認。
- 後端不要求用戶端憑證時，不需要選憑證。
- 網站訪客看不到這張憑證，所以沒有 SSL Check 位址（填了回 422 `binding_confirm_unseen`），推送結果是「已寫入，設備設定已確認」。後端不接受新憑證時，網站會中斷，而 CertRoboX 看不出來；推送前的對話框會提醒（N-12）。
- 憑證沒有「用戶端驗證」用途時提醒，不擋（N-11）。公開 CA 正在停發這種憑證，多半要用內部 CA。
- 只有自己建立的 Profile 會列出。內建的不能改，CertRoboX 也不自動複製（N-4）。
- 畫面一個 Profile 一列，列出經由 Real Server Pool 使用它的 Virtual Server（N-7）。Profile 可以設在 Pool 或其中的成員。

### DNS over TLS／HTTPS

- 兩者共用一張憑證。CertRoboX 不開關它們，也不改埠與介面（N-5）。
- **至少要先在設備上開啟一個**。兩個都關閉時，設備對寫入回「成功」卻不保留憑證，所以推送在改動設備之前停下（`device_unsupported`），表單也不能新增綁定（M5 WP-4n3）。和選哪一張憑證無關。開啟時設備要求一定要選憑證，可以先選 `Factory`。
- 兩個都關閉時，欄位可能還寫著先前的憑證名稱，但設備不當成使用中，憑證可以刪除；讀取設備時也不列為使用。
- 開啟時不能改回空白（-56），所以回滾與移除一定是換回推送前的憑證。
- 一個 VDOM 一列，Virtual Server 與 SSL Profile 欄是「—」（N-8）。
- SSL Check 位址填 `網域@IP:853`（DNS over TLS）或 `網域@IP:443`（DNS over HTTPS）；表單會顯示設備上已啟用的協定與埠。留空時以讀回設備設定確認（N-10）。
- 新增綁定時自動帶入 `網域@IP:埠`（M5 WP-4n3）：網域取自選的憑證，IP 是推送目標的管理位址，埠是 DNS over TLS 的埠（沒開時用 DNS over HTTPS 的埠）。設備不告知 DNS 在哪個介面提供服務，所以 DNS 在別的介面時要自己改 IP。`root` 以外的 VDOM、或埠與管理介面相同時不帶入。
- 沒有「伺服器驗證」用途或已過期的憑證不能選（M5 WP-4n3）。其他伺服器憑證都可以用，沒有 DNS over TLS 專用的憑證。

### 中繼憑證

兩種設定都不能附上中繼，所以不匯入（N-13）。Real Server SSL Profile 在 8.0.4 有 `intermediate-ca-group` 欄位，但它屬於 [C3D](https://docs.fortinet.com/document/fortiadc/8.0.0/new-features/385068/advanced-mtls-support-with-enhanced-client-authentication-and-c3d-8-0-1)：沒開 C3D 時設備回「成功」卻沒有存。憑證有中繼時表單會提醒，對方要自己有中繼憑證；DNS 的 SSL Check 也會因此警告憑證鏈不完整。

## VDOM（F-5）

> **API 的行為已用寫入探測確認**（2026-12-26 16:17、16:34，8.0.4，Independent Network，VDOM `root` 與 `804-vd1`）；CertRoboX 推送到全域群組已在 8.0.4 確認（2026-12-29）；**憑證與群組放在 VDOM 的完整推送還沒有實機驗證**。

設備的行為：

- 請求不帶 `?vdom=` 就是全域，只列出全域物件，不含各 VDOM（包括 `root`）自己的物件。
- 讀取帶 `?vdom=global` 會被拒絕（憑證）或回空清單（群組、Virtual Server）；只有匯入憑證與中繼時要帶 `vdom=global`。匯入沒有帶 `vdom` 回 -56。
- 全域的憑證、中繼與群組每個 VDOM 都看得到，也能放進 VDOM 自己的群組，但 VDOM 不能修改（-37，[8.0.4 手冊](https://docs.fortinet.com/document/fortiadc/8.0.4/administration-guide/688100/certificates)；8.0.3 與 7.6 的說明相同）。手冊寫 VDOM 可以建立自己的群組，API 也確認可行，但 8.0.4 的 VDOM 畫面沒有找到建立的地方（2026-12-26 專案負責人）。Client SSL Profile 由各 VDOM 自己建立（2026-12-26 專案負責人在 8.0.4 的畫面確認），不同 VDOM 的 Profile 可以使用同一個全域群組。
- 憑證、中繼與憑證群組的名稱全設備不能重複。別的 VDOM 用過的名稱回 -15，而且在這裡看不到是誰佔用。中繼 CA 群組沒有單獨測，視為相同。
- VDOM 的 Client SSL Profile 可以從全域群組改用 VDOM 自己的群組，也可以改回去；VDOM 的群組可以同時放 VDOM 與全域的憑證，搭配全域的中繼群組；使用中的群組不能刪除（-23）（寫入探測 7，2026-12-30 00:28，`804-vd1`）。
- 讀取時填了設備沒有的 VDOM，設備不回錯誤，憑證群組的清單仍列出全域的群組（2026-12-26 17:40 的推送）。

CertRoboX 的做法：

- 沒開 VDOM（`vdom-admin` 是 `disable`）：請求不帶 `?vdom=`（只有兩個上傳帶 `vdom=root`，與探測相同）；綁定填了 `root` 以外的 VDOM 時回 `device_invalid_params`。
- 開了 VDOM：`cert_group` 的請求都帶綁定的 `vdom`，憑證匯入到那個 VDOM，或依綁定的選擇匯入全域（O-7）；`management` 用全域。
- **全域的群組**（M5 WP-4i）：綁定的 `vdom` 是 `global`。憑證與中繼只匯入全域一次，在全域換群組成員，使用這個群組的所有 VDOM 同時換上；回滾、清理與從設備移除也都在全域（J-2、J-5）。SSL Check 位址可以是其中任何一個 Virtual Server（J-4），只確認那一個，但回滾是全部一起。
- 綁定填了一般 VDOM、群組卻是全域的（手動填寫，或舊的綁定）時回 `device_unsupported`，說明改用 `global`；`global` 配上某個 VDOM 自己的群組時回 `device_invalid_params`。兩種都不改設備。
- 綁定的 VDOM 不在設備的 VDOM 清單裡時回 `device_invalid_params`，說明裡有填的名稱，不改設備（J-10）。
- VDOM 自己的群組使用 VDOM 自己的物件：不沿用全域的憑證，清理與移除也只動綁定所在的地方（G-2）。
- 放在 VDOM 的憑證一律命名為 `<憑證簡稱>_<VDOM>_<到期日>`，例如 `www_804-vd1_20270325`，`root` 也一樣；放在全域的（包括管理介面）是 `g_<憑證簡稱>-<到期日>`（M5 WP-4s，取代 O-8 的 `www-804-vd1-20270325` 與 `www-20270325`）。名稱已被設備上的其他憑證使用時拒絕，不改設備。憑證的名稱以到期日結尾，才能分辨續簽的版本，所以 VDOM 在日期前面；群組的 VDOM 在結尾、Global 的開頭是 `g_`（M5 WP-4r，見「中繼的名稱」）。
- 名稱在寫入前先讀每個 VDOM 確認；仍被使用就停下，設備不變更（G-4）。
- 清理全域的憑證前，先確認沒有 VDOM 的群組使用它（G-6）。
- 新增綁定時，Virtual Server 選單顯示「名稱 (VDOM)」，選了就自動帶入 VDOM（V-1）。會一起換憑證的其他 Virtual Server 在儲存前列出（J-3）。
- 全域的 Client SSL Profile 不提供自動建立群組（G-5）；`global` 也不能用來自動建立群組（J-7）。
- 建立的群組與成員都在 Profile 所在的 VDOM，回滾也只動這個 VDOM（V-3）；憑證依綁定的選擇放在這個 VDOM 或全域（O-7）。
- Independent Network 與 Share Network 兩種模式用同一套做法：[8.0.4 手冊](https://docs.fortinet.com/document/fortiadc/8.0.4/administration-guide/442832/virtual-domain-vdom-and-administrative-domain-adom-overview)只寫網路與管理權限不同，沒有提到憑證。Share Network 還沒有實機驗證。
- Independent Network 的不同 VDOM 可以有相同的 IP。SSL Check 位址要填 crx-agent 連得到的那一個；連不到就留空，改以讀回設備設定確認（V-6）。

## HA（F-8）

設定與憑證由主機同步到其他成員，只能在主機改。每個工作先讀 `system_ha/status`，`local_state` 不是 `Standalone`、`Primary`、`Master` 就以 `device_rejected` 拒絕，不改設備。實驗室沒有 HA，主機與次機實際的文字未驗證：遇到沒看過的文字一律當成不能寫。

目標位址填主機的管理位址；主備切換後要手動改位址並重新釘選（改過位址後，指紋不會自動更新，由人確認一次；M5 WP-4t）。

## 錯誤對照

連不上 `device_unreachable`、逾時 `device_timeout`、指紋不符或沒有釘選 `device_trust_failed`、401 `device_auth_failed`（Token 不對或來源不在 Trusted Hosts）、403／400／405／429／500 與負數 `payload` 是 `device_rejected`、404 `device_unsupported`；群組、成員或 VDOM 不存在 `device_invalid_params`；其他 `device_api_error`。說明只有方法、路徑與代碼，不含設備的回應內容。

## 實驗室測試

```sh
cd backend
uv run pytest -m lab tests/test_fortiadc_lab.py -s
```

只在需要時手動執行。前提：`lab/inventory.yaml` 有 `fortiadc` 項目（格式見 `lab/inventory.example.yaml`）；有一個 Virtual Server 經自己的 Client SSL Profile 使用自己的 Local Certificate Group。有多台時用 `CRX_LAB_FORTIADC=<name>` 選一台。

步驟：1 記下開始的憑證，確認清單看得到 Virtual Server → 2 成功（A）→ 3 已回滾（B）→ 4 回滾失敗（C）→ 5 推送前連不到 → 6 換回開始的憑證並清理；7 管理介面（`management: true` 才跑：成功、已回滾、從設備移除）。

中途失敗時，在 GUI 把群組成員與「System > Settings > Basic」的 HTTPS Server Cert 改回開始時的憑證，再刪除名稱以 `crx-lab-` 開頭、註解為「Managed by CertRoboX」的測試憑證。

## 已知限制

- 上方「未實機驗證」的四項：換管理介面憑證、憑證與群組放在 VDOM 的完整推送、Real Server SSL Profile 與 DNS over TLS／HTTPS 的完整推送、HA 叢集。
- 每個 Virtual Server 各自的確認（M5 WP-4m）只用模擬設備測過。使用同一個群組的 Virtual Server 超過 20 個時，畫面只列出前 20 個，也只有它們能各自檢查。
- 「部分成功」會保留新憑證：沒有換成功的網站可能持續中斷，直到有人處理。
- 出廠管理憑證每台相同（見「注意」）。
- 內建群組（沒有選擇建立自己的群組時）、雙憑證、OCSP Stapling 的成員不支援。
- 從共用群組分出 Virtual Server、憑證放在 Global、群組名稱加上 VDOM（M5 WP-4p）還沒有實機驗證。指定多個成員的編號只在 8.0.4 探測過，7.6.8 沒有。
- 取代內建群組的新群組第一次推送時只有一張憑證；要用 SNI 時，推送後再加（WP-4k）。之後要從設備移除第一張憑證，得先移走其他成員。
- 從共用群組帶過來的憑證不會自動更新，也不會跟著原本的群組換；要各自新增綁定。
- 加一張憑證（WP-4k）在 7.6.8 還沒有驗證，也還沒有探測依網域選憑證的行為。兩張憑證有相同網域時，設備選哪一張只測過一組，所以 CertRoboX 直接擋下。
- 沒有填 SSL Check 位址時，自動建立與移除後只確認設備設定，不會確認對外的憑證。
- 建立綁定後、第一次推送前，如果 Client SSL Profile 被刪除，推送會回 `device_invalid_params`（找不到群組），不改設備。
- Forward Proxy（SSL 檢查用的簽章 CA）、SAML、Health Check 與 Global Load Balance 的憑證不支援。
- 中繼 CA 與群組沒有註解欄位，只能靠名稱辨認；清理只刪隨憑證一起沒人使用的。
- 上傳中途失敗時，已匯入的中繼 CA 與群組會留著，下次推送同一條鏈時沿用。
- `server_ssl` 與 `dns_tls` 不能附上中繼憑證；只由內容路由（Content Routing）指定的 Real Server Pool，不會追到它的 Virtual Server（M5 WP-4n）。
- HA 只有「次機拒絕寫入」的保護。
- 私鑰在 Python 記憶體中會有無法覆寫的副本（與其他 Connector 相同）。
