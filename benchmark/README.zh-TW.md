# IPv4 CIDR 清單查找比較

兩邊都採用前綴樹時，見 [Firewall 與 IPAddress 的 IPv4AddressTrie](trie.zh-TW.md)。比較字串查詢、預先解析後查找、建表時間和可達物件大小。

新版 API 與精簡前版本的 JMH 對照、五套函式庫的 10 萬條 CIDR 重測與可執行範例，見[直接呼叫 Java 的效能比較](direct.zh-TW.md)。

其他做法外加索引後的差距，見[五種 CIDR 查找方式](direct.zh-TW.md#五種-cidr-查找方式)。

這個獨立 Maven 專案直接編譯相鄰的 [Firewall 原始碼](../src/main/java/pers/clare/firewall/)，不需先安裝 SNAPSHOT，也不會把競品或量測工具加入 Firewall 的發布依賴。

## 重跑

在 Windows 的 PowerShell 7 使用 JDK 17 以上與 Maven 3.9，在 Firewall 根目錄執行以下指令。首次執行需能從 Maven Central 下載依賴。

```powershell
mvn test
./benchmark/run.ps1
```

可用 `-Settings` 指定 Maven 設定檔。腳本將替換 `benchmark/target/` 下的同名量測結果。只跑規則驗證與記憶體估算時，加上 `-ChecksOnly`。只想重新整理現有 JSON 與記憶體數據時，執行 `./benchmark/summarize.ps1`。

## 比較範圍

一次操作以一個已取得的 IP 字串查詢一份清單，回傳是否命中。輸入組成、規則建立、JOL 量測與邊界驗證均在計時範圍外。沒有 HTTP 傳輸、代理標頭解析、整條過濾器鏈、路徑授權或回應生成。

| 實作 | 量測的 API 與清單策略 |
|---|---|
| Firewall 工作樹 | 以內部的 `RuleRegistry` 整批建表，再直接查詢其中的 IP 規則（IPv4 二進位前綴樹）。既有數據測得時，是透過現已移除的 `getRule()` 取得同一份規則。未呼叫 `parse()`。 |
| Guardian Core 1.11.0 | 依對應版本 `IpFilter.matchesAny` 的做法，以 `stream().anyMatch` 逐條呼叫 `IpMatcher.matches`。CIDR 字串在查詢時解析。 |
| Jetty Util 12.0.35 | `InetAddressSet` 預建網段，查詢時將輸入字串轉一次 `InetAddress`，再呼叫 `test`。集合內依雜湊表順序比對。沒有啟動 Jetty 伺服器或執行 `InetAccessHandler`。 |
| Spring Security Web 6.5.10 | 每條預建一個 `IpAddressMatcher`，以陣列迴圈逐條呼叫 `matches(String)`，任一命中即停止。這是本測試組合出的清單策略，Spring 也能接自訂索引。 |
| jCasbin 1.99.0 | 一條 CIDR 一筆 policy，模型 `r = ip`、`p = cidr`、`m = ipMatch(r.ip, p.cidr)`，效果 `some(where (p.eft == allow))`。使用 `SyncedEnforcer`（讀鎖）並關閉日誌，查詢呼叫 `enforce(ip)`。Enforcer 對每筆 policy 執行一次比對運算式，沒有網段索引。 |

[查找程式](src/main/java/bench/CidrLookup.java) 使用固定種子 20261225，從 10.0.0.0/8 的不同 /25 區塊取前半段 /26 作為規則，保留後半段為相鄰未命中區，避免整批網段合併為單一前綴。每組循環使用 4,096 個預先生成的查詢，交替查命中和未命中，命中位置均勻隨機抽樣。較慢的組合可能只走過序列的一部分。各組在啟動時驗證首、中、末三個網段的四個邊界值。

[規則檢查](src/main/java/bench/RuleChecks.java) 另對照 IPv4、IPv6 與不對齊網段。輸出依序為 Firewall、Guardian、Jetty、Spring、jCasbin，Y 表示命中，N 表示未命中，E 表示建表時拒絕，X 表示查詢時拋出例外。jCasbin 一欄只印出實際結果，不設期望值。重疊路徑檢查只針對 Firewall 與 Guardian 的 URL 選擇工具，交換群組順序各跑一次。

## 讀取結果

- JMH 1.37 分開量測吞吐量與取樣延遲。每一組每模式一個獨立 JVM、單執行緒、G1、512 MiB 固定堆積。預熱 3 × 500 ms，量測 4 × 750 ms。各組僅一個 fork，適合觀察數量級和規模趨勢。
- 上表與已公布的數據使用 Spring Security 6.5.10。為修正已知弱點，[POM](pom.xml) 已改用 Spring Security 7.2.1、Spring Boot 4.2.1 和 Jackson 2.21.9，尚未以新版本重測效能，重跑結果不可直接與舊數據比較。
- `lookup.json` 為全組結果。為增加慢速組別的樣本，`extended.json` 將 Guardian、Spring、jCasbin 的 100,000 條兩種模式延長到 6 × 2 秒，`casbin10k.json` 另將 jCasbin 1 萬條延長到 6 × 2 秒。首次 Guardian 10,000 條吞吐量量測期間同機另有驗證工作，因此以 `repeat.json` 的獨立重跑取代該格。彙整依固定順序取代，沒有依分數挑選。
- `results.csv` 的每秒查詢數為吞吐量換算。P99 取樣單位為微秒，`samples` 為取樣直方圖總次數。JMH GC 分析器的 `gc.alloc.rate.norm` 取自吞吐量模式，包含查詢過程的短命物件，與常駐空間分開看。
- `footprint.csv` 來自 JOL 0.17 的 `GraphLayout`，從每個查找物件計算可達物件大小，包含保留的清單、索引與共用物件。排除探測字串陣列及不再被引用的建表暫存資料。此值是估算，不能解讀為程序實體記憶體或建表峰值。
- 輸入分布、查詢命中率、JIT、GC 與計時器解析度都會影響數字。不能外推至固定 IP、路徑群組、完整 HTTP 請求或多執行緒服務。

## 版本來源

[Guardian IP Filter 原始碼包](https://repo.maven.apache.org/maven2/io/github/biggg-guardian/guardian-ip-filter-core/1.11.0/guardian-ip-filter-core-1.11.0-sources.jar) · [Guardian Core 原始碼包](https://repo.maven.apache.org/maven2/io/github/biggg-guardian/guardian-core/1.11.0/guardian-core-1.11.0-sources.jar) · [Jetty Util 原始碼包](https://repo.maven.apache.org/maven2/org/eclipse/jetty/jetty-util/12.0.35/jetty-util-12.0.35-sources.jar) · [Spring Security Web 原始碼包](https://repo.maven.apache.org/maven2/org/springframework/security/spring-security-web/6.5.10/spring-security-web-6.5.10-sources.jar) · [jCasbin 原始碼包](https://repo.maven.apache.org/maven2/org/casbin/jcasbin/1.99.0/jcasbin-1.99.0-sources.jar)
