# Firewall 與 IPAddress 的前綴樹比較

2026-12-27，在同一組 10 萬條 IPv4 /26 上，Firewall 2.1.0-SNAPSHOT 和 IPAddress 5.5.1 的 IPv4AddressTrie 都使用前綴索引。兩邊都判斷「IP 有沒有落在任一網段」。4,096 個探測值和 12 個網段邊界案例全部符合預期。

## 結果

**每次從字串查詢，Firewall 吞吐量約為 IPv4AddressTrie 的 4.17 倍。** 兩邊都預先解析 IP 後，差距仍約為 4.41 倍。先前逐條比對的數千倍差距大幅縮小。下表的 ± 為 JMH 報告的 99.9% 信賴區間半寬，倍數由平均值計算，僅代表這次測試。

| 操作 | Firewall | IPv4AddressTrie | 比較 |
|---|---:|---:|---|
| 字串查詢，每秒百萬次 | 10.26 ± 0.37 | 2.46 ± 0.47 | Firewall 吞吐量 4.17 倍 |
| 已解析 IP 查詢，每秒百萬次 | 15.54 ± 1.60 | 3.52 ± 0.91 | Firewall 吞吐量 4.41 倍 |
| 全量建表，毫秒 | 19.46 ± 5.26 | 106.56 ± 3.58 | IPv4AddressTrie 耗時 5.48 倍 |
| 字串查詢，配置 B/op | 24 | 760 | 每次查詢的暫時配置 |
| 已解析 IP 查詢，配置 B/op | 約 0 | 96 | 每次查詢的暫時配置 |
| 全量建表，配置 MiB/op | 69.43 | 118.34 | 含建表期間的暫時物件 |

兩個 JVM 的預解析查找分別為 Firewall 1,601 萬、1,506 萬次／秒，IPv4AddressTrie 406 萬、298 萬次／秒。有跨輪波動，尤其後者。這裡直接測 [IpRules](../src/main/java/pers/clare/firewall/rule/IpRules.java)，不同於先前從 FirewallRule 視圖開始的測試。不可把兩次分數相減解讀成版本提升。

## 記憶體差在哪裡

| JOL 從索引根物件量得 | 物件數 | 可達大小 | 相對 Firewall |
|---|---:|---:|---:|
| Firewall | 213,180 | 4.88 MiB | 1.00 |
| IPv4AddressTrie，直接保存字串解析取得的前綴 | 2,077,642 | 110.70 MiB | 22.69 |
| IPv4AddressTrie，以數值重建前綴 | 1,277,617 | 50.29 MiB | 10.31 |

Firewall 的節點只保存兩個子節點參照，終端共用。JOL 統計 213,177 個節點共 5,116,248 bytes。IPv4AddressTrie 有 200,000 個節點共 8,000,000 bytes，另有位址、區段、陣列及解析資料。字串建表後可達的 IPAddressString 和 ParsedIPAddress 各 100,001 個。改以數值建立索引鍵後兩者各只剩 1 個，整數陣列也從 100,005 個降到 5 個。因此記憶體差異不能全歸因於樹節點。

數值對照組驗證了整棵樹相等及所有探測值，僅量物件大小，表中的吞吐量和建表時間只適用於直接保存字串解析結果的版本。兩種索引功能不同，Firewall 只需判定命中，IPv4AddressTrie 還保存可取回的位址物件。檢查 5.5.1 位元碼可見 elementContains 會進入建立 OpResult 的查找路徑，實際每次配置量採 JMH GC 分析器結果，未分攤個別物件的耗時。

## 測法與重跑

[比較程式](src/main/java/pers/clare/firewall/rule/TrieComparison.java) 只在獨立 benchmark 模組使用 IPAddress 5.5.1。使用 [CidrLookup](src/main/java/bench/CidrLookup.java) 產生的 100,000 個 IPv4 /26，每個網段與相鄰未覆蓋區段各占一半。固定種子 20261225，輪流命中和未命中，共 4,096 筆循環查詢。每輪計時前檢查所有查詢結果，再核對首、中、末三個網段的 0、63、64、127 四個偏移。這是有重複輸入的單執行緒測試，不涵蓋 IPv6、重疊規則、動態合併、併發或服務延遲。

- 字串組將同一批字串交給 `IpRules.match(String)` 和 `new IPAddressString(ip).getAddress().toIPv4()` 搭配 `IPv4AddressTrie.elementContains()`。比較的是這兩條呼叫路徑。
- 預解析組在計時前取得 IPAddress 的 IPv4Address，並觸發 Firewall 的 IpAddress.bytes() 以完成延遲解析。透過 benchmark 同套件存取內部方法，沒有修改正式 API。
- 建表組從既有 CIDR 字串清單建立全新索引，Firewall 呼叫 `IpRules.compile`，IPAddress 逐筆轉成前綴區塊後加入 trie。建表時間包含解析及 JVM 回收成本。JOL 0.17 另外使用獨立程序，僅從兩個索引根物件各自走訪。數字包含可達的共用物件，不代表程序記憶體或建表峰值。

Windows、i9-13900HX、Temurin 21.0.10、JMH 1.37、單執行緒、G1 固定 512 MiB。每項 2 個獨立 JVM，各預熱 4 × 500 ms，量測 5 × 700 ms。JOL 程序堆積上限 3 GiB。透過 PowerShell 7 在專案根目錄執行，需 Maven 3.9 和已快取的依賴。

```powershell
./benchmark/trie.ps1 -Offline
```

僅重查正確性與物件大小可加 `-ChecksOnly`。原始輸出位於 `benchmark/target/trie.json`、`trie.log` 與 `trie-size.txt`。本次保存的 [60 筆量測](trie-20261227.csv) 逐一列出兩個 JVM 各次的分數、單位及每次操作的配置量。
