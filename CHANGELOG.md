# Changelog

## [0.2.0](https://github.com/MarxChen/certrobox/compare/v0.1.0...v0.2.0) (2026-12-12)


### Features

* **agent:** M4 WP-1 工作協定與 crx-agent 骨架 ([#46](https://github.com/MarxChen/certrobox/issues/46)) ([0c85e2b](https://github.com/MarxChen/certrobox/commit/0c85e2be08a033c9cb7a053e4001c06ee43ee074))
* **audit:** 稽核 Log 加推送目標與憑證欄位，刪除對話框與工作明細修正（M4 WP-7 後續） ([#55](https://github.com/MarxChen/certrobox/issues/55)) ([c371148](https://github.com/MarxChen/certrobox/commit/c371148c810dd1a36606d97881488b2e0a51d7e2))
* **certs:** 憑證下載（M2 WP-4） ([#21](https://github.com/MarxChen/certrobox/issues/21)) ([58a3901](https://github.com/MarxChen/certrobox/commit/58a3901395fa063208637b6691a7b691ff41baff))
* **certs:** 憑證匯入 API 與版本（M2 WP-3） ([#20](https://github.com/MarxChen/certrobox/issues/20)) ([cf8e75f](https://github.com/MarxChen/certrobox/commit/cf8e75ff5916a850c0d19209219342d2a37b7c88))
* **certs:** 憑證庫資料表與私鑰加密介面（M2 WP-1） ([#18](https://github.com/MarxChen/certrobox/issues/18)) ([22466f4](https://github.com/MarxChen/certrobox/commit/22466f401569d3203e41840679d99cf074753316))
* **certs:** 憑證清單與明細（M2 WP-7a） ([#24](https://github.com/MarxChen/certrobox/issues/24)) ([685ac32](https://github.com/MarxChen/certrobox/commit/685ac3248dbae1ec31f83735a26b3a387991b8c1))
* **certs:** 憑證解析、政策檢查與鏈建構（M2 WP-2） ([#19](https://github.com/MarxChen/certrobox/issues/19)) ([986be3a](https://github.com/MarxChen/certrobox/commit/986be3a041f6bf57393780c9fb3c37cabd6952e9))
* **certs:** 自簽與 CSR（M2 WP-6） ([#23](https://github.com/MarxChen/certrobox/issues/23)) ([ee7b8fa](https://github.com/MarxChen/certrobox/commit/ee7b8fafb78edd303a18bded561cfd8cc14c7d7b))
* **certs:** 鏈補齊（M2 WP-5） ([#22](https://github.com/MarxChen/certrobox/issues/22)) ([045d79f](https://github.com/MarxChen/certrobox/commit/045d79f672109cecba29d80592d57eeff169054e))
* **checker:** 廢止查詢與 worker 線上檢測工作（M3 WP-3b） ([#34](https://github.com/MarxChen/certrobox/issues/34)) ([53759a8](https://github.com/MarxChen/certrobox/commit/53759a842b5f82f032784fc13274ebfd38680cc5))
* **checker:** 規則引擎離線判斷（M3 WP-3a） ([#33](https://github.com/MarxChen/certrobox/issues/33)) ([a453d79](https://github.com/MarxChen/certrobox/commit/a453d792a24030fcdc5c170fc119221dde82ae29))
* **connectors:** FortiGate 管理介面 Connector（M4 WP-6） ([#56](https://github.com/MarxChen/certrobox/issues/56)) ([a7a981f](https://github.com/MarxChen/certrobox/commit/a7a981fc3de966cac282736a19b59d0a8fa80130))
* **connectors:** Proxmox VE Connector ([#50](https://github.com/MarxChen/certrobox/issues/50)) ([b5ffccc](https://github.com/MarxChen/certrobox/commit/b5ffcccbc2115bca6eeee6df2aefb7a1d7db59f5))
* **inspection:** 新檢測頁加上網域@IP:埠的範例 ([#41](https://github.com/MarxChen/certrobox/issues/41)) ([cbb4e58](https://github.com/MarxChen/certrobox/commit/cbb4e583d0168cacabf4b7d66ccc07deb1a8993b))
* **inspection:** 本次更換政策（M3 WP-5） ([#38](https://github.com/MarxChen/certrobox/issues/38)) ([2ad5c36](https://github.com/MarxChen/certrobox/commit/2ad5c367a848f54ab25a8fd1f7f64b15e1a2aecb))
* **inspection:** 檔案與憑證庫版本檢測（M3 WP-4b） ([#37](https://github.com/MarxChen/certrobox/issues/37)) ([88e2a7f](https://github.com/MarxChen/certrobox/commit/88e2a7fba726ecac45804f00bb512d21e6e86e9b))
* **inspection:** 檢測頁、檢測紀錄與結果頁（M3 WP-6a） ([#39](https://github.com/MarxChen/certrobox/issues/39)) ([71093b0](https://github.com/MarxChen/certrobox/commit/71093b0168d2360e9c248cbb1527d29fa74aac33))
* **inspection:** 版本檢測、更換政策畫面與上線前檢測（M3 WP-6b） ([#40](https://github.com/MarxChen/certrobox/issues/40)) ([5577eae](https://github.com/MarxChen/certrobox/commit/5577eaead1cc71b72de4dcb3746c3b952ae34db7))
* **inspection:** 線上檢測 API、檢測結果資料表與權限（M3 WP-4a） ([#36](https://github.com/MarxChen/certrobox/issues/36)) ([75ef95d](https://github.com/MarxChen/certrobox/commit/75ef95d9a5e459397d3db8cffb0b8eb427dbcb67))
* **probe:** TLS 探測（M3 WP-2） ([#31](https://github.com/MarxChen/certrobox/issues/31)) ([63d6496](https://github.com/MarxChen/certrobox/commit/63d6496a2edea1c14854177af8c8d70a30d89fac))
* **push:** M4 WP-2a 推送目標與綁定 ([#47](https://github.com/MarxChen/certrobox/issues/47)) ([34551ef](https://github.com/MarxChen/certrobox/commit/34551ef1399d13992dfecec853c408bb0f03d245))
* **push:** M4 WP-2b 推送工作 ([#48](https://github.com/MarxChen/certrobox/issues/48)) ([9ae93d5](https://github.com/MarxChen/certrobox/commit/9ae93d5c74a1ab3153e9554d3e30a1038a779946))
* **push:** 刪除綁定時從設備移除憑證（M4 WP-7） ([#54](https://github.com/MarxChen/certrobox/issues/54)) ([543fa87](https://github.com/MarxChen/certrobox/commit/543fa87ee1d81bb40742ac1bafab03e3ab962a17))
* **push:** 管理介面指紋釘選與單一憑證設備的重傳回滾 ([#49](https://github.com/MarxChen/certrobox/issues/49)) ([56cfaa1](https://github.com/MarxChen/certrobox/commit/56cfaa176cc275bfcfcec38000b418f6bcecae5b))
* **push:** 綁定的 SSL Check 位址、狀態與立即檢查（M4 WP-4c） ([#53](https://github.com/MarxChen/certrobox/issues/53)) ([7346489](https://github.com/MarxChen/certrobox/commit/7346489a37e3c346a0e00613c26609194cc6ee26))
* **truststore:** 信任庫管理（M3 WP-1） ([#30](https://github.com/MarxChen/certrobox/issues/30)) ([bf85e34](https://github.com/MarxChen/certrobox/commit/bf85e34c27a8495a0334d7b768422412bf542241))
* **ui:** 憑證的下載與補齊鏈畫面（M2 WP-7c） ([#26](https://github.com/MarxChen/certrobox/issues/26)) ([c7e9415](https://github.com/MarxChen/certrobox/commit/c7e9415ad578ae457751dd51de5d4a73ee9e6fe6))
* **ui:** 憑證的匯入、自簽與 CSR 畫面（M2 WP-7b） ([#25](https://github.com/MarxChen/certrobox/issues/25)) ([da99e3d](https://github.com/MarxChen/certrobox/commit/da99e3d5ef34e25c9dee66e7ca23b02264ce0e62))
* **ui:** 推送目標與綁定畫面（M4 WP-4a） ([#51](https://github.com/MarxChen/certrobox/issues/51)) ([323fee7](https://github.com/MarxChen/certrobox/commit/323fee7ff5f91c73458ff02390788f742495e730))
* **ui:** 立即推送與推送紀錄畫面（M4 WP-4b） ([#52](https://github.com/MarxChen/certrobox/issues/52)) ([070830a](https://github.com/MarxChen/certrobox/commit/070830ac8204eb4b3f217838fb86261ab34821cb))
* 介面修正（M1c 後手動驗證回饋）：按鈕外框、整頁版面、使用者子選單、多 IdP 導向 ([#15](https://github.com/MarxChen/certrobox/issues/15)) ([38bd931](https://github.com/MarxChen/certrobox/commit/38bd9317c4dfbc7146db963df053478159136d4a))
* 介面通用改善：路徑導覽、表格欄位設定、側欄標示、SVG Logo ([#13](https://github.com/MarxChen/certrobox/issues/13)) ([723cbf2](https://github.com/MarxChen/certrobox/commit/723cbf24aa91ba6d9f5d5fd9bd7113b57407d694))
* 介面風格：設計 tokens、深淺主題、字型打包與狀態徽章（M1e） ([#9](https://github.com/MarxChen/certrobox/issues/9)) ([21942a1](https://github.com/MarxChen/certrobox/commit/21942a184d1e92f601b94028aae96323c313a517))
* 外部身分登入 SAML / OIDC（M1c） ([#14](https://github.com/MarxChen/certrobox/issues/14)) ([31375a1](https://github.com/MarxChen/certrobox/commit/31375a1bdb1f64bc3295b2ab1bc1cb49bd9bf0d3))
* 密碼規則與稽核 Log 欄位設定（M1d） ([#12](https://github.com/MarxChen/certrobox/issues/12)) ([ba527b9](https://github.com/MarxChen/certrobox/commit/ba527b981d6e1584f9109c5fd458ccc40614d0b2))
* 管理畫面：客戶、Site、使用者、信任 IP 與稽核 Log 查詢 / 匯出（M1b） ([#6](https://github.com/MarxChen/certrobox/issues/6)) ([eafba51](https://github.com/MarxChen/certrobox/commit/eafba5113ef10e8be54e5dc97cf8073eaae4393e))


### Bug Fixes

* **agent:** 從 FortiGate 移除後能清掉憑證與私鑰，並加上 lab 回應錄製 ([#61](https://github.com/MarxChen/certrobox/issues/61)) ([394daa3](https://github.com/MarxChen/certrobox/commit/394daa333c5c91bd787a1918712120c84201c8e9))
* **api:** 驗證錯誤回應不再帶回原始輸入（RSK-01） ([#17](https://github.com/MarxChen/certrobox/issues/17)) ([d3ceca7](https://github.com/MarxChen/certrobox/commit/d3ceca77149af0c6100ba7e8e67149ce79ef9a55))
* **certs:** PFX 接受 BER 編碼（Windows／Java 匯出） ([#28](https://github.com/MarxChen/certrobox/issues/28)) ([ed77734](https://github.com/MarxChen/certrobox/commit/ed77734d3389096df6c98c84c965cc1fdf5ebe76))
* **connectors:** FortiGate 改用下載 API 比對 CA 與讀取指紋（M4 WP-6 實機修正） ([#57](https://github.com/MarxChen/certrobox/issues/57)) ([d3382d7](https://github.com/MarxChen/certrobox/commit/d3382d7cb99e6f147325766fe1116b532433cd71))
* **connectors:** Proxmox 重新載入後等 10 秒，避免檢查連到舊 worker ([#60](https://github.com/MarxChen/certrobox/issues/60)) ([ce5d642](https://github.com/MarxChen/certrobox/commit/ce5d642200517ea4360a0990925e52dd5a45434d))
* **connectors:** Proxmox 重新載入等背景工作結束，避免連續 reload 讓 pveproxy 停掉 ([#59](https://github.com/MarxChen/certrobox/issues/59)) ([58fca18](https://github.com/MarxChen/certrobox/commit/58fca18db7ce2e0bcdf44da2cb7d8f7e3801c2d0))
* **deploy:** api 容器不能連外網 ([#32](https://github.com/MarxChen/certrobox/issues/32)) ([68f7c9c](https://github.com/MarxChen/certrobox/commit/68f7c9c455bbc275987bb00ee88b6643d7313951))
* **probe:** 握手被重置時重試一次 ([#35](https://github.com/MarxChen/certrobox/issues/35)) ([4d9da74](https://github.com/MarxChen/certrobox/commit/4d9da746afa043b3dd879ec3353af60d4ea4e264))
* 主要色底的選中狀態改用淺色文字 ([#11](https://github.com/MarxChen/certrobox/issues/11)) ([2a6a45b](https://github.com/MarxChen/certrobox/commit/2a6a45b503c81d3f9e0a159b1e5e814fea18f5b7))

## 0.1.0 (2026-11-24)


### Features

* 建立專案骨架（M0） ([#1](https://github.com/MarxChen/certrobox/issues/1)) ([246f007](https://github.com/MarxChen/certrobox/commit/246f007e1537923bb355d9c93c007b9a1220d3ed))
