# 實驗室測試 IdP（Keycloak）

給手動測試外部身分登入（SAML 2.0、OIDC）用的 Keycloak，**不屬於正式部署**（`deploy/docker-compose.yml` 不含它），也不可用於正式環境。自動化測試不需要它：`backend/tests` 在執行時才產生測試金鑰，並自行簽出 SAML 回應與 OIDC token。

repo 裡沒有任何密碼、client secret 或金鑰：realm 範本（`realm/crx-lab-realm.json`）以 `${...}` 引用環境變數，值寫在 `lab/idp/.env`（不 commit）。

## 網路

- Keycloak 只開在 `KC_BIND_IP`，必須是**瀏覽器和 CertRoboX worker 都連得到**的實驗室位址：
  - SAML：只有瀏覽器需要連到 IdP。
  - OIDC：worker 也要連到 discovery、token、JWKS 端點。
- 不能用 `127.0.0.1`：容器連不到主機的 loopback，worker 的位址防護也會擋 loopback。
- 不能用 Docker 網段（`CRX_DOCKER_NETWORK`）內的位址，原因相同。
- Keycloak 以 http 執行，所以 CertRoboX 的 `deploy/.env` 要暫時設 `CRX_SSO_ALLOW_INSECURE_HTTP=true`，測完改回 `false`。

## 步驟

1. 在 CertRoboX 以系統管理員登入，進「使用者 › 外部帳號來源」：
   - 新增一個 SAML 來源和一個 OIDC 來源，層級選要測試的客戶。
   - 在詳細頁設定「允許的 email 網域」，必須包含測試使用者 email 的網域。
   - 複製畫面上「要填到 IdP 的資訊」：SAML 的 Entity ID、ACS URL，OIDC 的 Redirect URI。
2. `cp lab/idp/.env.example lab/idp/.env`，填入所有值，包括上一步複製的網址，以及自訂的 client secret、管理員與測試使用者密碼。
3. 啟動：`docker compose --env-file lab/idp/.env -f lab/idp/docker-compose.yml up -d`。realm `crx-lab` 會自動匯入。
4. 回到 CertRoboX 設定兩個來源：
   - **SAML**：「IdP metadata」貼上 `${KC_HOSTNAME}/realms/crx-lab/protocol/saml/descriptor` 的內容。email 屬性留空即可，NameID 為 email 格式。
   - **OIDC**：
     - issuer 填 `${KC_HOSTNAME}/realms/crx-lab`。
     - client ID 填 `certrobox`。
     - client secret 填 `CRX_OIDC_CLIENT_SECRET` 的值。
     - 按「重新取得設定」確認 worker 連得到。
   - 啟用兩個來源。
5. 在 CertRoboX 建立外部帳號，email 與 `LAB_USER_EMAIL` 相同；或在來源開啟「首次登入自動建立」。
6. 登出後在登入頁輸入該 email，應導向 Keycloak，登入後回到 CertRoboX。

## 可以順便測的項目

- **角色對應**：測試使用者在 `crx-operators` 群組，SAML 屬性與 OIDC claim 都叫 `groups`。設定對應「`groups` 等於 `crx-operators` → 操作員」，再以自動建立測試。
- **另要求 TOTP**：在來源開啟後，登入回來應進入 TOTP 步驟；尚未綁定的帳號會進入設定頁。
- **信任 IP**：對外部帳號設定不含目前來源的信任 IP，登入應失敗，稽核 Log 記為 `source_ip_not_trusted`。
- **AuthnRequest 簽章**：範本預設不驗 SP 簽章（`saml.client.signature=false`）。若要驗證，可在 Keycloak 匯入 CertRoboX 的 SP metadata，或把 SP 憑證貼進該 client 的 Keys 頁，再開啟 Client signature required。

## Google（真實 IdP）

Google 不需要這個 Keycloak：

1. 在 Google Cloud Console 建立「OAuth 用戶端 ID（網頁應用程式）」。
2. 已授權的重新導向 URI 填 CertRoboX 畫面上的 Redirect URI。開發環境為 `https://localhost:8443/api/auth/sso/oidc/<來源 id>/callback`。
3. 在 CertRoboX 新增 OIDC 來源：
   - issuer 填 `https://accounts.google.com`。
   - 填入 client ID 與 client secret。
   - 限定 Google Workspace 網域時填「Hosted domain（hd）」。
4. Google 需要 worker 能連外網（`accounts.google.com`、`oauth2.googleapis.com`、`www.googleapis.com`）。

完整的手動測試清單見 PR 說明的「真實 IdP 測試清單」。
