# JT Process Performance Analyzer

## 🎉 最新版本

### Windows v2.12.0 (2026-12-27)
- 🆕 **依 CPU 核心收集**：加上 `-PerCore`，記錄每一顆核心的使用率
- 🆕 新增欄位 `LogicalProcessors`、`MaxThreadCPUPercent`、`CoreCPUPercents`
- ✅ 大幅降低收集時的 CPU 用量：一次系統呼叫取得所有 Process，不再每次取樣都查 WMI
- ✅ 取樣間隔準確：等待時間會扣掉收集花的時間
- 🐛 修正 `CPUPercent` 只記到一小段時間，改成整個取樣間隔的平均
- 🐛 修正 `ServiceNames` 一直是空的

### Linux v1.1.0 (2026-12-27)
- 🆕 **依 CPU 核心收集**：加上 `--per-core`，新增欄位與 Windows 版相同
- ✅ 大幅降低收集時的 CPU 用量：全部用 Bash 內建功能讀 `/proc`，不再啟動外部程式
- 🐛 修正命令列含逗號時，後面的欄位整列錯位
- ⚠️ 需要 Bash 4.2 或更新版本

### Windows v2.11.0 (2025-12-21)
- 🆕 **新增 IOPS 監控**：IOReadOpsSec / IOWriteOpsSec
- ✅ 從 WMI 讀取 ReadOperationCount 和 WriteOperationCount
- ✅ 與 Linux 版本欄位完全同步

### Linux v1.0.16 (2025-12-21)
- 🆕 **移除 bc 依賴**：只使用 POSIX 標準工具
- ✅ 改用 awk 處理所有浮點數運算
- ✅ 適用於所有 Linux 發行版、容器、嵌入式系統

---

## 📖 簡介

**JT Process Performance Analyzer** 是一款全方位的 Process 效能監控與分析工具，支援 **Windows** 和 **Linux** 平台，能夠深入收集 CPU、記憶體、I/O、Thread、Handle/FD 等多種效能指標，並提供記憶體洩漏偵測功能。

### 🖥️ 跨平台支援

| 平台 | 腳本檔案 | 狀態 | 最新更新 |
|-----|---------|------|---------|
| **Windows** | `jt_procperf_analyzer.ps1` | ✅ v2.12.0 | 🆕 依 CPU 核心收集 |
| **Linux** | `jt_procperf_analyzer.sh` | ✅ v1.1.0 | 🆕 依 CPU 核心收集 |
| **欄位對照** | [欄位對照表](./FIELD_MAPPING.md) | ✅ 完整 | 共用欄位＋Linux 專屬欄位 |

---

## 📖 簡介（Windows 版本）

**JT Process Performance Analyzer (Windows)** 是一款全方位的 Windows Process 效能監控與分析工具，能夠深入收集 CPU、記憶體、I/O、Thread、Handle 等多種效能指標，並提供記憶體洩漏偵測功能。

### ✨ 主要特色

- ✅ **完整的效能指標收集**
  - CPU 使用率、CPU Time、User/Kernel Time、Priority
  - 記憶體（Working Set、Private、Virtual、Paged/Non-Paged）
  - I/O 速率（Read/Write KB/s）、🆕 **IOPS**（Read/Write Ops/sec）
  - Thread 與 Handle 計數
  - Process 狀態、Owner、版本資訊

- ✅ **記憶體洩漏偵測**
  - 自動追蹤記憶體增長趨勢（MB/分鐘）
  - Handle 洩漏偵測（Handle 增長速率）
  - 自動標記可疑的記憶體洩漏 Process

- ✅ **彈性的篩選機制**
  - 包含/排除名單（Include/Exclude）
  - 精確比對、萬用字元、正規表示式
  - CPU/記憶體門檻篩選

- ✅ **多種輸出格式**
  - JSON（含 Metadata）
  - CSV（Excel 相容，含註解）
  - TSV（Tab 分隔）

- ✅ **即時寫入模式** 🔥 NEW!
  - 資料邊收集邊寫入檔案（不需等待完成）
  - 可隨時開啟檔案查看進度
  - 隨時中斷（Ctrl+C）不損失已收集資料
  - 避免記憶體佔用過高

- ✅ **友善的使用者介面**
  - 即時進度顯示（百分比、ETA）
  - 彩色輸出（成功/警告/錯誤）
  - 執行摘要報告
  - 寫入狀態即時提示

- ✅ **完整的錯誤處理**
  - 環境檢查（PowerShell 版本、權限、磁碟空間）
  - 錯誤計數與統計
  - 可選的詳細日誌（Transcript）

---

## 🚀 快速開始

### Windows 版本

**系統需求**
- **作業系統**: Windows 7 / Server 2008 R2 或更新版本
- **PowerShell**: 5.1 或更新版本（建議 7.x）
- **權限**: 一般使用者（部分進階指標需管理員權限）

**安裝**
```powershell
# 1. 下載 jt_procperf_analyzer.ps1
# 2. 解除封鎖（可選）
Unblock-File -Path .\jt_procperf_analyzer.ps1
```

**基本使用**
```powershell
# 使用預設設定（60 分鐘，每 60 秒，CSV 格式）
.\jt_procperf_analyzer.ps1

# 自訂監控時長與間隔
.\jt_procperf_analyzer.ps1 -D 30 -I 15

# 輸出 JSON 格式
.\jt_procperf_analyzer.ps1 -F JSON -O "C:\PerfLogs"
```

### Linux 版本

**系統需求**
- **作業系統**: 任何 Linux 發行版（需支援 `/proc` 檔案系統）
- **Shell**: Bash 4.2 或更新版本
- **工具**: `awk`、`date`（POSIX 標準工具，預載）
- **權限**: 一般使用者（建議用 root 取得完整資訊）

**安裝**
```bash
# 1. 下載 jt_procperf_analyzer.sh
# 2. 賦予執行權限
chmod +x jt_procperf_analyzer.sh
```

**基本使用**
```bash
# 使用預設設定（60 分鐘，每 60 秒，CSV 格式）
bash jt_procperf_analyzer.sh

# 自訂監控時長與間隔
bash jt_procperf_analyzer.sh -d 30 -i 15

# 輸出 JSON 格式
bash jt_procperf_analyzer.sh -f json -o "/var/log/perf"
```

---

## 📚 使用範例

### 範例 1: 監控特定 Process

**Windows:**
```powershell
# 只監控 Chrome 瀏覽器
.\jt_procperf_analyzer.ps1 -IncludeProcesses "chrome" -MatchMode Wildcard

# 監控多個 Process
.\jt_procperf_analyzer.ps1 -IncludeProcesses "chrome","firefox","msedge"
```

**Linux:**
```bash
# 只監控 nginx
bash jt_procperf_analyzer.sh --include "nginx" --match-mode wildcard

# 監控多個 Process
bash jt_procperf_analyzer.sh --include "nginx,mysql,redis"
```

### 範例 2: 效能門檻篩選

**Windows:**
```powershell
# 只收集 CPU > 5% 的 Process
.\jt_procperf_analyzer.ps1 -MinimumCPU 5

# 結合 CPU 與記憶體門檻
.\jt_procperf_analyzer.ps1 -MinimumCPU 10 -MinimumMemoryMB 50
```

**Linux:**
```bash
# 只收集 CPU > 5% 的 Process
bash jt_procperf_analyzer.sh --min-cpu 5

# 結合 CPU 與記憶體門檻
bash jt_procperf_analyzer.sh --min-cpu 10 --min-memory 50
```

### 範例 3: 記憶體洩漏偵測

**Windows:**
```powershell
# 長時間監控（6 小時）以偵測記憶體洩漏
.\jt_procperf_analyzer.ps1 -D 360 -I 60 -F JSON -L

# 查看輸出檔案，找出 PossibleMemoryLeak = true 的 Process
```

**Linux:**
```bash
# 長時間監控（6 小時）以偵測記憶體洩漏
bash jt_procperf_analyzer.sh -d 360 -i 60 -f json

# 查看輸出檔案，找出 PossibleMemoryLeak = true 的 Process
```

### 範例 4: 高頻率短時間監控

**Windows:**
```powershell
# 5 分鐘高頻監控（每秒取樣）
.\jt_procperf_analyzer.ps1 -D 5 -I 1 -NP
```

**Linux:**
```bash
# 5 分鐘高頻監控（每 5 秒取樣）
bash jt_procperf_analyzer.sh -d 5 -i 5 --quiet
```

### 範例 5: 依 CPU 核心收集

多核心主機上，用滿一顆核心的程式在 `CPUPercent` 只會顯示一小部分（8 核心時約 12.5%）。加上這個參數，可以看出是哪幾顆核心忙、哪支程式有執行緒用滿一顆核心。

**Windows:**
```powershell
.\jt_procperf_analyzer.ps1 -D 10 -I 15 -PerCore
```

**Linux:**
```bash
bash jt_procperf_analyzer.sh -d 10 -i 15 --per-core
```

### 範例 6: 靜默模式（適合排程任務）

**Windows:**
```powershell
# 靜默模式（最小化輸出）
.\jt_procperf_analyzer.ps1 -Q

# 結合靜默模式與日誌
.\jt_procperf_analyzer.ps1 -Q -L
```

**Linux:**
```bash
# 靜默模式
bash jt_procperf_analyzer.sh --quiet

# 搭配 cron 排程使用
# 0 */6 * * * /path/to/jt_procperf_analyzer.sh -d 60 -i 60 --quiet
```

---

## 🔥 即時寫入功能（Real-time Streaming）

### 什麼是即時寫入？

從 v2.0 開始，工具採用**即時寫入模式**，資料會邊收集邊寫入檔案，而不是等到全部完成才寫入。

### 優點

✅ **資料安全**：即使程式崩潰或手動中斷（Ctrl+C），已收集的資料不會遺失
✅ **即時查看**：監控期間可以開啟檔案查看進度
✅ **記憶體友善**：不會在記憶體中累積大量資料
✅ **長時間監控**：適合 24 小時以上的長時間監控

### 如何使用？

**完全自動！不需要任何特殊參數。**

```powershell
# 正常執行即可，資料會自動即時寫入
.\jt_procperf_analyzer.ps1 -D 60

# 執行中可以開啟檔案查看（檔案會立即產生）
# 位置：腳本所在目錄\process_metrics_*.csv
```

### 執行期間的提示訊息

```
[INFO] 開始收集效能資料（即時寫入模式：每個取樣間隔寫入一次）...
[INFO] 輸出檔案：C:\Users\...\process_metrics_20251213_143000.json
[INFO] 提示：資料正在即時寫入，您可以隨時開啟檔案查看或按 Ctrl+C 中斷

[寫入] 間隔 1/360：已儲存 156 個 Process（總計 156 筆記錄）
[寫入] 間隔 2/360：已儲存 158 個 Process（總計 314 筆記錄）
[寫入] 間隔 3/360：已儲存 155 個 Process（總計 469 筆記錄）
...
```

**說明**：
- 每個取樣間隔（例如每 10 秒）會寫入一次
- 該間隔的所有 Process 資料會一起寫入（不是每個 Process 寫一次）
- 顯示「已儲存 N 個 Process」= 這個間隔收集了幾個 Process
- 顯示「總計 X 筆記錄」= 從開始到現在累計收集的 Process 數量

### 隨時中斷不損失資料

如果您需要提前結束監控：

1. **按 `Ctrl + C`** 中斷執行
2. 已收集的資料**已經安全儲存**在檔案中
3. 直接開啟檔案即可分析

### 測試即時寫入

快速測試（1 分鐘）：

```powershell
# Windows
.\jt_procperf_analyzer.ps1 -D 1 -I 5

# Linux
bash jt_procperf_analyzer.sh -d 1 -i 5

# 執行期間立即開啟腳本所在目錄
# 您會看到檔案即時產生並持續增大
```

### 技術細節

- **寫入策略**：每個取樣間隔結束後，把該間隔的所有 Process 資料一起寫入
  - 例如：10 秒間隔，收集到 150 個 Process，會一次寫入這 150 個 Process 的資料
  - 而不是每個 Process 就寫一次（減少 I/O 次數）
- **檔案格式**：
  - CSV/TSV：先寫入標頭，然後逐行 append
  - JSON：使用 JSONL 格式（每行一個 JSON 物件，每個間隔寫入多行）
- **效能影響**：極小（按間隔批次寫入，平衡即時性與效能）

---

## 📊 輸出格式說明

### JSON 格式

```json
{
  "Metadata": {
    "CollectionStart": "2025-12-13 14:30:00",
    "CollectionEnd": "2025-12-13 15:30:00",
    "DurationMinutes": 60,
    "IntervalSeconds": 10,
    "TotalSamples": 1234,
    "Parameters": {
      "IncludeProcesses": ["chrome"],
      "ExcludeProcesses": [],
      "MatchMode": "Wildcard",
      "MinimumCPU": 0,
      "MinimumMemoryMB": 0
    }
  },
  "Metrics": [
    {
      "Timestamp": "2025-12-13 14:30:00",
      "ProcessName": "chrome",
      "ProcessID": 12345,
      "CPUPercent": 15.23,
      "WorkingSetMB": 512.45,
      "PrivateMemoryMB": 480.12,
      "IOReadKBSec": 123.45,
      "IOWriteKBSec": 56.78,
      "ThreadCount": 42,
      "HandleCount": 1234,
      "MemoryGrowthMBPerMin": 2.5,
      "HandleGrowthPerMin": 5,
      "PossibleMemoryLeak": false,
      ...
    }
  ]
}
```

### CSV 格式

```csv
# Process Performance Metrics
# Collection Start: 2025-12-13 14:30:00
# Collection End: 2025-12-13 15:30:00
# Duration: 60 minutes
# Interval: 10 seconds
# Total Samples: 1234
Timestamp,ProcessName,ProcessID,CPUPercent,WorkingSetMB,PrivateMemoryMB,...
2025-12-13 14:30:00,chrome,12345,15.23,512.45,480.12,...
```

---

## 🔍 收集的效能指標清單

### 基本資訊
- `Timestamp` - 取樣時間
- `ProcessName` - Process 名稱
- `ProcessID` - Process ID (PID)
- `ProcessPath` - 執行檔完整路徑
- `CommandLine` - 啟動命令列
- `Owner` - 執行帳戶（Domain\User）
- `CompanyName` - 程式發行者
- `ProductVersion` - 程式版本

### CPU 指標
- `CPUPercent` - CPU 使用率（%），整台主機的所有邏輯處理器合計為 100%
- `LogicalProcessors` - 邏輯處理器數量
- `MaxThreadCPUPercent` - 最忙的一條執行緒的 CPU 使用率，一顆核心為 100%；讀不到時是空的（需要 `-PerCore` 或 `--per-core`）
- `CoreCPUPercents` - 各核心使用率，格式 `0=12.5;1=98.0`，只寫在每次取樣的第一列（需要 `-PerCore` 或 `--per-core`）
- `CPUTimeTotalSec` - 累積 CPU 時間（秒）
- `UserTimeSec` - 使用者模式時間
- `PrivilegedTimeSec` - 核心模式時間
- `PriorityClass` - 優先權類別
- `BasePriority` - 基礎優先權

### 記憶體指標
- `WorkingSetMB` - 實體記憶體使用量（MB）
- `PrivateMemoryMB` - 私有記憶體（MB）
- `VirtualMemoryMB` - 虛擬記憶體（MB）
- `PagedMemoryMB` - 可分頁記憶體（MB）
- `NonPagedMemoryMB` - 不可分頁記憶體（MB）
- `PeakWorkingSetMB` - 歷史最高記憶體使用（MB）

### 記憶體洩漏指標
- `MemoryGrowthMBPerMin` - 記憶體增長速率（MB/分鐘）
- `HandleGrowthPerMin` - Handle 增長速率（個/分鐘）
- `PossibleMemoryLeak` - 可疑洩漏標記（true/false）

### I/O 指標
- `IOReadKBSec` - 磁碟讀取速率（KB/秒）
- `IOWriteKBSec` - 磁碟寫入速率（KB/秒）
- `IOOtherKBSec` - 其他 I/O 速率（KB/秒）
- `IODataKBSec` - 總 I/O 速率（KB/秒）
- `IOReadOpsSec` - 讀取 IOPS
- `IOWriteOpsSec` - 寫入 IOPS

### Thread 與 Handle
- `ThreadCount` - 執行緒數量
- `HandleCount` - 控制碼數量

### Process 狀態
- `StartTime` - 啟動時間
- `UptimeHours` - 執行時長（小時）
- `Responding` - 是否回應中
- `SessionID` - 工作階段 ID

---

## 🛠️ 進階使用技巧

### 1. 分析記憶體洩漏

使用 PowerShell 分析輸出的 JSON 檔案：

```powershell
# 讀取 JSON 檔案
$Data = Get-Content -Path "process_metrics_20251213_143000.json" | ConvertFrom-Json

# 找出可疑的記憶體洩漏 Process
$LeakProcesses = $Data.Metrics | Where-Object { $_.PossibleMemoryLeak -eq $true } |
    Group-Object -Property ProcessName |
    Select-Object Name, Count

$LeakProcesses | Format-Table -AutoSize

# 繪製特定 Process 的記憶體趨勢圖（需要額外模組）
$ChromeData = $Data.Metrics | Where-Object { $_.ProcessName -eq "chrome" }
$ChromeData | Select-Object Timestamp, WorkingSetMB | Export-Csv -Path "chrome_memory.csv" -NoTypeInformation
```

### 2. 找出 CPU 使用率最高的 Process

```powershell
$Data = Get-Content -Path "process_metrics_20251213_143000.json" | ConvertFrom-Json

$TopCPU = $Data.Metrics |
    Group-Object -Property ProcessName |
    ForEach-Object {
        [PSCustomObject]@{
            ProcessName = $_.Name
            AvgCPU      = [Math]::Round(($_.Group | Measure-Object -Property CPUPercent -Average).Average, 2)
            MaxCPU      = [Math]::Round(($_.Group | Measure-Object -Property CPUPercent -Maximum).Maximum, 2)
            Samples     = $_.Count
        }
    } | Sort-Object -Property AvgCPU -Descending | Select-Object -First 10

$TopCPU | Format-Table -AutoSize
```

### 3. I/O 密集型 Process 分析

```powershell
$Data = Get-Content -Path "process_metrics_20251213_143000.json" | ConvertFrom-Json

$TopIO = $Data.Metrics |
    Group-Object -Property ProcessName |
    ForEach-Object {
        [PSCustomObject]@{
            ProcessName   = $_.Name
            AvgReadKBSec  = [Math]::Round(($_.Group | Measure-Object -Property IOReadKBSec -Average).Average, 2)
            AvgWriteKBSec = [Math]::Round(($_.Group | Measure-Object -Property IOWriteKBSec -Average).Average, 2)
            TotalIOKBSec  = 0
        }
    }

$TopIO | ForEach-Object { $_.TotalIOKBSec = $_.AvgReadKBSec + $_.AvgWriteKBSec }
$TopIO | Sort-Object -Property TotalIOKBSec -Descending | Select-Object -First 10 | Format-Table -AutoSize
```

### 4. 排程自動化監控

建立 Windows 工作排程器任務：

```powershell
$Action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-ExecutionPolicy Bypass -File C:\Scripts\jt_procperf_analyzer.ps1 -D 60 -Q -L"

$Trigger = New-ScheduledTaskTrigger -Daily -At "02:00AM"

$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName "Process Performance Monitor" `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Description "每日凌晨 2 點執行 Process 效能監控"
```

---

## ❓ 常見問題 (FAQ)

### Q1: 執行時出現「無法載入，因為這個系統禁止執行指令碼」

**A:** 這是 PowerShell 執行原則限制，請使用以下任一方式解決：

```powershell
# 方法 1: 臨時繞過執行原則
powershell.exe -ExecutionPolicy Bypass -File .\jt_procperf_analyzer.ps1

# 方法 2: 解除檔案封鎖
Unblock-File -Path .\jt_procperf_analyzer.ps1

# 方法 3: 變更執行原則（需管理員權限）
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

### Q2: 為什麼有些 Process 的 CPU 使用率顯示為 0？

**A:** CPU 使用率需要兩次取樣才能計算，因此第一次迭代時所有 Process 的 CPU 使用率都會是 0。從第二次迭代開始會顯示正確的數值。

### Q3: I/O 指標全部顯示為 0

**A:** 可能原因：
1. 第一次取樣時尚未建立基準值（第二次迭代後會正常）
2. Process 確實沒有 I/O 活動
3. WMI 查詢失敗（權限不足或 WMI 服務異常）

建議以管理員權限執行腳本。

### Q4: 輸出檔案中文顯示為亂碼

**A:** 確保腳本檔案以 **UTF-8 with BOM** 編碼儲存，並且輸出路徑沒有特殊字元。

### Q5: 監控時系統變慢

**A:** 監控本身會消耗資源，建議：
1. 增加取樣間隔（-I 30 或更長）
2. 使用篩選條件減少監控的 Process 數量
3. 跳過不需要的指標（-SkipIOMetrics）

### Q6: 如何只監控目前正在執行的特定 Process？

**A:** 先查詢 Process ID，然後使用 IncludeProcesses：

```powershell
# 取得 Process 名稱
$ProcessName = (Get-Process -Id 1234).Name

# 監控該 Process
.\jt_procperf_analyzer.ps1 -IncludeProcesses $ProcessName
```

### Q7: 記憶體洩漏偵測的門檻可以調整嗎？

**A:** 可以！修改腳本中 `Get-MemoryLeakIndicators` 函式的判斷邏輯（477-479 行）：

```powershell
# 預設門檻
if ($LeakIndicators.MemoryGrowthMBPerMin -gt 5 -or $LeakIndicators.HandleGrowthPerMin -gt 10)

# 調整為更嚴格的門檻
if ($LeakIndicators.MemoryGrowthMBPerMin -gt 2 -or $LeakIndicators.HandleGrowthPerMin -gt 5)
```

---

## 🔧 疑難排解

### 錯誤：「無法建立輸出目錄」

**解決方法:**
- 檢查路徑是否正確
- 確認有寫入權限
- 使用絕對路徑而非相對路徑

### 錯誤：「Access Denied」或權限相關錯誤

**解決方法:**
- 以管理員權限執行 PowerShell
- 右鍵點選 PowerShell → 「以系統管理員身分執行」

### 效能計數器無法存取

**解決方法:**
```powershell
# 重建效能計數器
lodctr /R

# 確認 Performance Logs and Alerts 服務正在執行
Get-Service -Name "pla" | Start-Service
```

### WMI 查詢失敗

**解決方法:**
```powershell
# 重啟 WMI 服務
Restart-Service -Name "Winmgmt" -Force
```

---

## 📝 檔案編碼注意事項

**重要：** 腳本檔案必須以 **UTF-8 with BOM** 編碼儲存，否則中文註解可能無法正確顯示。

### 儲存方式
- **Visual Studio Code**: 點選右下角編碼 → "Save with Encoding" → "UTF-8 with BOM"
- **PowerShell ISE**: 預設為 UTF-8 with BOM（無需額外設定）
- **Notepad++**: 編碼選單 → "以 UTF-8-BOM 格式編碼"

---

## 📄 授權與支援

- **授權**: MIT License
- **作者**: Jason Cheng (Jason Tools)
- **版本**:
  - Windows: v2.12.0 (2026-12-27) - 依 CPU 核心收集、降低 CPU 用量
  - Linux: v1.1.0 (2026-12-27) - 依 CPU 核心收集、降低 CPU 用量

### 意見回饋與問題回報

如有任何問題、建議或錯誤回報，請聯繫開發團隊或建立 Issue。

---

## 📊 資料分析工具

收集完效能資料後，可使用以下線上工具進行深入分析：

### 🔗 JT Process Performance Analyzer - 線上分析工具

**網址**：https://it.jason.tools/?tool=process-perf

**功能特色**：
- ✅ **圖表視覺化**：CPU、記憶體、I/O 趨勢圖
- ✅ **自動分析**：記憶體洩漏、CPU 異常、I/O 瓶頸偵測
- ✅ **互動式篩選**：依 Process、時間範圍篩選資料
- ✅ **效能報告**：自動產生分析報告
- ✅ **支援格式**：CSV、JSON、TSV

**使用方式**：
1. 開啟線上工具網址
2. 上傳收集的 CSV 或 JSON 檔案
3. 工具自動分析並產生視覺化圖表
4. 匯出分析報告

---

## 🎯 效能分析關鍵指標參考

### CPU 瓶頸
- `CPUPercent` > 80% 持續時間長
- `PrivilegedTimeSec` 高於 `UserTimeSec`（可能是 Driver 或 Kernel 問題）

### 記憶體洩漏
- `MemoryGrowthMBPerMin` > 5 持續增長
- `HandleGrowthPerMin` > 10 持續增長
- `PossibleMemoryLeak` = true

### I/O 瓶頸
- `IODataKBSec` > 10000（高 I/O 負載）
- `IOWriteKBSec` 遠高於 `IOReadKBSec`（大量寫入）

### 資源洩漏
- `HandleCount` 持續增長且不回收
- `ThreadCount` 異常增長

### 異常 Process
- `Responding` = false（未回應）
- `UptimeHours` 過長但持續高 CPU（可能卡住）
- `CPUPercent` = 100% 持續（可能進入無窮迴圈）

---

**Happy Monitoring! 🚀**
