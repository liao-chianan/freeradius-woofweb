# freeradius-woofweb專案介紹


在Debian上配合開源專案freeradius的自製簡易管理web介面與mod，用來管理校內的無線網路Wi-Fi 的 802.1X 認證，  
通用各大廠牌無線網路設備(Unifi / Forti / Cisco / Mikrotik...)，適合校內有多廠牌AP的管理情境  
後端驗證可搭配mac address白名單、google workspace帳號、samba AD帳號、以及外部proxy代理，並具備登入成功/失敗的稽核紀錄

感謝freeradius原始開發團隊 https://github.com/FreeRADIUS/

# 不綁定 AP 廠牌

本系統使用標準的 RADIUS / 802.1X 協定，不需要搭配特定廠牌的 AP 或控制器，也不用安裝廠商的專屬軟體。
**只要 AP 支援 802.1X（WPA2 / WPA3-Enterprise）並可指定外部 RADIUS 伺服器，就可以搭配運作**，例如：

- Fortinet FortiAP
- Cisco
- Aruba
- Ubiquiti UniFi
- MikroTik
- 其他支援 802.1X 的 AP

校內同時有多種廠牌、或日後汰換設備時，帳號、放行名單、SSID 規則與稽核紀錄都集中在這台主機，不必跟著 AP 重新建立。

使用部分功能時，AP 或控制器需要支援：

- **依 SSID 決定驗證方式**：RADIUS 請求的 Called-Station-Id 要包含 SSID（格式為 `AP MAC:SSID`，部分廠牌要在控制器上設定）
- **動態 VLAN**：要支援並開啟由 RADIUS 指派 VLAN
- **MAC 名單放行**：要支援 MAC 認證（MAC Authentication）

# 支援認證方式(依 SSID 關鍵字決定驗證方式與 VLAN)：

- **放行裝置MAC名單**：可判斷SSID來源，透過以 MAC 認證白名單放行，可依裝置指定 VLAN
- **AD 帳號**：可判斷SSID來源，結合AD或Samba dc，透過winbind搭配PEAP-MSCHAPv2進行驗證，具備群組放行、群組VLAN與黑名單機制，可設定單日帳號使用裝置上限
- **Google Workspace 帳號**：可判斷SSID來源，開啟Google Workspace LDAP功能後，透過Google Secure LDAP 驗證，具備機構放行、機構VLAN與黑名單機制，可設定單日帳號使用裝置上限
- **Proxy 代理**：可判斷SSID來源，將使用者認證機制轉發至外部radius(像是eduroam)，具備帳號黑名單+白名單（關鍵字）過濾機制，可設定單日單一帳號使用裝置上限

# 系統功能：
- **平台相容性最佳化**：ios / android / windows 可直接連線，無須另外安裝描述檔或特定軟體
- **自訂憑證**：可自簽憑證或引入外部CA
- **管控功能**：AD帳號/Google帳號支援群組放行與黑名單機制，亦可限制單一帳號每天僅能用幾台設備連線，Proxy 代理具備帳號黑白名單（關鍵字）機制，亦可限制單一帳號每天僅能用幾台設備連線
- **稽核紀錄**：所有裝置認證成功/失敗都有紀錄，可設定保留紀錄天數，並可透過AP管理，自行匯入AP設備清冊，比對使用者透過哪一台AP上線


## Google 登入快取

Google Secure LDAP 有查詢頻率上限。大量裝置同時連線時（例如上課鐘響、全班一起開機），可能因為超過上限而登入失敗。
啟用快取後，同一組帳號密碼在設定的時間內再次登入，不必重新詢問 Google，換 AP 或換裝置也適用。

到「系統設定 → Google 登入快取」勾選啟用，並設定快取時間（1 到 1440 分鐘，預設 60 分鐘），儲存後立即生效。**預設為關閉**。

- **管控照常執行**：使用快取登入時，黑名單、機構放行、機構 VLAN、裝置數上限都會檢查，也會留下登入紀錄，並標示是「Google」還是「登入快取」
- **不保存密碼**：快取只放在記憶體，以雜湊值比對，FreeRADIUS 重新啟動後就會清空
- **Google 短暫斷線時**：還在快取時間內的帳號仍可登入

啟用前請注意：

- 在 Google 變更密碼或停用帳號後，舊的帳號密碼最久要等快取時間到期才會失效。需要立即生效時，請按「立即清除快取」，或將帳號加入黑名單
- 快取只減少重複登入的查詢，每個帳號的第一次登入仍然要詢問 Google
- 輸入錯誤的密碼不會被快取，每次都會詢問 Google，建議同時啟用「密碼錯誤鎖定」
- 只適用 Google 帳號，AD、MAC 名單與 Proxy 代理不受影響

## 安裝方式

在全新的 Debian 13，用有 sudo 權限的帳號執行（Debian 預設沒有 curl，所以用 wget）：

```bash
wget -O install.sh https://raw.githubusercontent.com/liao-chianan/freeradius-woofweb/main/install.sh && sudo bash install.sh
```
就可以用一行指令裝好 FreeRADIUS 與網頁管理介面，管理學校或企業 Wi-Fi 的 802.1X 認證。

第一次安裝會詢問管理介面的連接埠（直接按 Enter 用預設的 3333或者自行輸入）。

裝完會顯示一次性連結，用瀏覽器開啟後完成初始化。管理介面是 `https://<主機 IP>:<連接埠>/woofradius/`，其他路徑（包括 `/`）一律回 404，外部掃描看不到登入頁。一開始用自簽憑證，所以瀏覽器會出現警告。連接埠與路徑存在 `/etc/radius-manager/web.env`。

連結遺失可用這個方式找回：`sudo radius-manager setup-url`

### 需要開放的連線

| 方向 | 連接埠 | 用途 |
|---|---|---|
| 控制器／AP → 這台 | UDP 1812 | RADIUS 認證 |
| 管理者 → 這台 | TCP 3333（安裝時可改） | 管理介面 |
| 這台 → 網域控制站 | TCP 88、389、445 | AD（有啟用才需要） |
| 這台 → ldap.google.com | TCP 636 | Google（有啟用才需要） |

## 初始化精靈

1. 單位名稱與時區
2. 管理者帳號（強密碼）
3. 管理介面的來源 IP 限制（預填目前連線的 IP）
4. RADIUS secret 與用戶端網段
5. AD 帳號驗證（可驗證連線，失敗可跳過）
6. Google 帳號驗證（可驗證連線，失敗可跳過）
7. RADIUS 伺服器憑證與名稱
8. SSID 規則與名單裝置的預設 VLAN

全部都可以之後到「系統設定 → 主機與驗證設定」變更，也可以在那裡重新驗證 AD 與 Google。

## 版本更新

選單最右方的「版本更新」頁：

- 開啟時自動比對目前版本與 GitHub 上最新的版本標籤（`vX.Y.Z`），列出新版本的說明（取自該版本的 `CHANGELOG.md`）
- **更新**：再次輸入管理者密碼後在背景執行；先備份目前的程式與全部設定，再用新版本的 `install.sh` 安裝（失敗會自動切回原本的版本）。FreeRADIUS 與網頁服務會重新啟動
- **回溯**：每次更新或回溯前的備份保留最近 10 份，可從頁面重新安裝備份中的程式（設定與資料維持現狀）
- **校驗**：下載 GitHub 上同一版本，逐一比對已安裝的程式檔（SHA-256）
- **匯出設定**：再次輸入密碼後下載 .tar.gz，內含金鑰與私鑰，請妥善保存

發行新版本：更新 `VERSION` 與 `CHANGELOG.md`（「## X.Y.Z (日期)」一段），提交後打上 `vX.Y.Z` 標籤並推送。

## 管理指令

```bash
sudo radius-manager setup-url     # 重新產生初始化連結
sudo radius-manager reset-admin   # 重設管理者密碼
sudo radius-manager clear-ip      # 被來源 IP 限制鎖在外面時
radius-manager version            # 目前版本
```

## 安全設計

- 網頁服務以無特權帳號 `radmgr` 執行並有 systemd 沙箱，碰不到 RADIUS 金鑰
- 需要 root 的操作透過佇列交給 `radius-manager-helper`，它會重新驗證所有輸入，不經過 shell，密碼不放命令列
- 初始化連結是一次性的，建立管理者後立即失效
- 登入失敗 5 次鎖定 5 分鐘，拒絕跨站 POST，管理介面走 HTTPS
- `auth_badpass` 與 `auth_goodpass` 一律關閉，避免 PAP／GTC 的明文密碼寫進 log


## 更新

重新執行安裝指令即可更新程式，設定與資料都會保留。設計細節與之後的網頁更新功能見 [docs/UPDATING.md](docs/UPDATING.md)。

## 解除安裝

```bash
sudo bash uninstall.sh --yes
```

會刪除所有設定與資料，並移除 FreeRADIUS 與 Samba，無法復原。

## 授權

[MIT](LICENSE)
