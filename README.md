# NIKKE（勝利女神：妮姬）PC 啟動器植入事件 自檢掃描

> 2026/10 社群俗稱「騰訊 尼基病毒」：騰訊旗下 Level Infinite 發行的 **NIKKE PC 啟動器**，其 CDN 上 4 個官方 JS 檔被竄改，啟動器開啟時會載入 `insightjs.com` 的惡意載入器，再下載 Lua 遠端控制代理程式，竊取瀏覽器密碼、帳號與 28 種加密貨幣錢包資料，並可截圖、執行指令。
> 影響期間：約 **2026/09/27 ~ 2026/11/04**。影響 Windows，以及透過 Proton / Wine 執行的 Linux / Steam Deck。

## 結論先講

- **Windows**：雙擊 `Run-Check.cmd`，看最後的「結論」。
- **Linux / Steam Deck**：`python3 scripts/nikke_check.py`
- 程式**只讀取、不刪除、不修改**，只會在 `reports/` 寫報告。
- Windows 版只顯示 Microsoft Defender 手動離線掃描指引，不會啟動掃描或要求重開機。

| 結論 | 退出碼 | 意義 |
|---|---|---|
| 未發現已知 IOC | 0 | 沒找到目前公開的指標（不等於 100% 安全） |
| 可疑 | 1 | 找到需查證的跡象，不等於感染 |
| 高度疑似感染 | 2 | 找到高風險的事件指標 |
| 掃描不完整／設定錯誤 | 3 | 未找到啟動器目錄、或無法讀取設定；不代表安全 |

## 使用方式

### Windows
```
Run-Check.cmd
```
或在 PowerShell：
```powershell
powershell -NoProfile -File .\scripts\Check-NikkeInfection.ps1 -GamePath "D:\NIKKE"
# -NoPrompt  不顯示離線掃描指引（自動化用）
```
不需要系統管理員權限。若系統政策禁止執行指令碼，請遵循裝置管理政策。

### Linux / Steam Deck（Proton / Wine）
```bash
python3 scripts/nikke_check.py                         # 自動搜尋 Steam compatdata / ~/.wine / ~/Games
python3 scripts/nikke_check.py --prefix ~/.wine --game-path "~/.wine/drive_c/NIKKE"
```

## 檢查項目

| # | 項目 | 嚴重度 |
|---|---|---|
| 1 | `Launcher\intl_service\*.log` 內 `k2f_chan registered`、`agent started as`、`lua downloaded` | HIGH |
| 2 | `Launcher\log\tinyget` 內 `insight.bundle` 下載成功紀錄、LuaJIT 檔頭 `1B 4C 4A 01`、已知雜湊、`k2f.lua` | HIGH |
| 2a | 官方手動指引所列的 tinyget 日誌檔名與 205,135 位元組大小 | MEDIUM |
| 3 | `%APPDATA%\nikke_launcher*\tbs_cache`：LevelDB `k2f.agent` | HIGH |
| 4 | 同上：4 個 loader 的 Code Cache 鍵、HSTS 紀錄、快取含 `insightjs` | MEDIUM |
| 5 | `%TEMP%\k2f-bcreds-*`、`k2f_screen_*`、`k2f-keyscan-*` | HIGH |
| 6 | `HKCU\Software\Classes\CLSID\{E77CC89B-7401-4C04-8CED-149DB35ADD04}\InprocServer32`（HKLM 同名為正常元件） | HIGH |
| 7 | `%LOCALAPPDATA%\Google\Chrome\User Data\PlatformExperienceHelper\<64 hex>\platform_experience_helper.dll` | HIGH |
| 8 | 已載入上述 DLL 的程序、對惡意 IP 的連線 | HIGH |
| 9 | DNS 快取查過 `insightjs.com` | MEDIUM |

## 架構

```
Run-Check.cmd                     Windows 一鍵執行
scripts/Check-NikkeInfection.ps1  Windows 掃描器（PowerShell 5.1+）
scripts/nikke_check.py            Linux / Proton 掃描器（Python 3.8+，僅標準函式庫）
ioc/iocs.json                     所有 IOC（可直接替換更新，兩支程式共用）
reports/                          掃描報告（.txt / .json，已 gitignore）
```

更新指標：兩個平台共用 `ioc/iocs.json`。報告可能含裝置名稱、本機路徑或日誌片段，分享前請遮蔽個資。

## 若結果為「高度疑似感染」

1. 關閉 NIKKE 啟動器，暫停使用。
2. 用**另一台乾淨裝置**改密碼：加密貨幣錢包（建立新助記詞並轉移資產）→ Email → 遊戲帳號 → 瀏覽器已存密碼，並登出所有工作階段。
3. 本工具不負責清除，請依[官方手動指引](https://nikke.hotcool.tw/News_detail-241)核對再處理。
4. 依官方指引更新防毒軟體並掃描；如需進行 Windows 離線掃描，請先儲存工作。

## IOC 來源與待補

12/7 公告更正已納入比對，符合官方日誌檔名與大小只列為可疑。官方手動處理與帳號保護請以[官方指引](https://nikke.hotcool.tw/News_detail-241)為準；更新後的啟動器另有[官方安全檢查](https://nikke.hotcool.tw/News_detail-250)。下列社群資料為補充，並非官方完整特徵庫：
- MotherSphere gist：<https://gist.github.com/MotherSphere/d6c049a09ba8ac3085c51ee9df24a4e5>
- WormW/nikke_malware_analysis issue #1：<https://github.com/WormW/nikke_malware_analysis/issues/1>
- whykusanagi/nikke_malware：<https://github.com/whykusanagi/nikke_malware>
- CyberInsider、Seoul Economic Daily 報導

待補項目見 `ioc/iocs.json` 的 `pending`：`service_util.dll` 路徑、loader 完整雜湊；SRUM 流量比對需手動。
