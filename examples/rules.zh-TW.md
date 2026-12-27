# IP、網域、HTTP 方法、規則群組與監控

## 直接執行 Java 範例

建置 JAR 後，在專案根目錄用 JDK 17 以上執行[範例](FirewallExample.java)。範例在記憶體建立請求，無須啟動伺服器。

```shell
java -cp target/firewall-3.0.0-SNAPSHOT.jar examples/FirewallExample.java
```

範例依序驗證路徑群組的方法和 IP 限制、全域封鎖優先於忽略路徑、同名替換、拒絕無效 CIDR 及移除規則。全部符合預期時會輸出 `All checks passed.`。另見[直接呼叫的效能比較](../benchmark/direct.zh-TW.md)。

## YAML 設定名稱對照

**不相容變更**　`firewall.rule` 和 `firewall.additional-rule` 已改為 `firewall.rules` 下的具名規則，例如 `rule` 改成 `rules.local`，`additional-rule` 改成 `rules.cloud`。名稱可以自訂，只用來識別，**不會依環境切換，所有規則會同時生效**。只想在某個環境使用的規則，請放在該環境的 profile 設定檔。不同名稱的同類清單會合併。兩個設定檔在同一名稱下設定同一份清單時，Spring Boot 只採用優先順序較高的那份。沒有內容的規則組請整段省略，只寫 `cloud:` 會讓啟動失敗。Java 請將 `FirewallConfiguration` 的 `getRule()` 和 `getAdditionalRule()` 改為 `getRules()`。

每組規則都使用下表右欄的新名稱。清單名稱統一用複數。`client` 指用戶端，`remote` 指直接連線到服務的主機。

| 已移除的名稱 | 新名稱 |
|---|---|
| `allow-ip` | `allowed-client-ips` |
| `allow-remote-ip` | `allowed-remote-ips` |
| `block-ip` | `blocked-client-ips` |
| `block-remote-ip` | `blocked-remote-ips` |
| `defend-path` | `protected-paths` |
| `defend-allow-ip` | `protected-path-client-ips` |
| `defend-allow-remote-ip` | `protected-path-remote-ips` |
| `defend-groups` | `path-groups` |
| `ignore-path` | `ignored-paths` |
| `allow-cross-domain` | `allowed-origins` |

**本次更名不相容舊設定。** Spring Boot 啟動時會拒絕 `firewall` 下的未知欄位，包含舊名稱，以及直接寫在 `rules` 下而沒有名稱的規則。升級前請同步修改每組規則和各群組內的 IP 欄位。`paths` 和 `methods` 維持原名。

使用 `properties.setAllowedClientIps(...)` 設定用戶端白名單。群組類別為 `FirewallProperties.PathGroup`。

**不相容變更**　`FirewallService` 的規則 getter 和公開的 `FirewallRule` 類別已移除，請用 `parse(FirewallRequest)` 取得判斷結果。`FirewallProperties` 的讀寫方法維持不變。

`protected-paths` 的所有路徑共用一份 `protected-path-client-ips`。省略這份清單時，即使直接連線 IP 符合 `protected-path-remote-ips`，也會拒絕請求。如只需限制直接連線來源，請使用 `path-groups`，在群組內設定 `paths` 與 `allowed-remote-ips`。

## Package 遷移

**不相容變更。** 類別已依用途分到不同 package。請更新 import 並重新編譯呼叫端。YAML 設定名稱和方法行為不變。

| 類別 | Package |
|---|---|
| `EnableFirewall` | `pers.clare.firewall` |
| `FirewallConfiguration`、`FirewallAutoConfiguration` | `pers.clare.firewall.config` |
| `FirewallProperties`、`FirewallRequest`、`FirewallReason`、`FirewallResult` | `pers.clare.firewall.vo` |
| `FirewallService` | `pers.clare.firewall.service` |

`rule` package 中的類別僅供函式庫內部使用，日後可能變動。

## Java API 名稱對照

**不相容變更**　`parse` 只接受獨立的 `pers.clare.firewall.vo.FirewallRequest`。已移除四、五、六參數多載與舊巢狀請求類別。請更新呼叫端後重新編譯。原本四參數呼叫會略過部分直接連線 IP 檢查，現在只要設定對應白名單，就必須提供符合的直接連線 IP。下表左欄的舊方法與常數已移除，請改用右欄名稱。

```java
var request = new FirewallRequest(method, path, url, origin, clientIp, remoteIp);
FirewallResult result = service.parse(request);
```

**公開的布林檢查方法已移除。** 請用 `parse(FirewallRequest)` 判斷整個請求。**特別注意：空白名單等於全部放行**，與沒有設定相同，不會報錯。`protected-path-remote-ips` 為空時，不檢查直接連線 IP。

**個別檢查方法不能再覆寫。** 自訂檢查請放在應用程式中，於 `parse()` 之前或之後執行。

| 已移除的名稱 | 目前的 `FirewallReason` |
|---|---|
| `DEFEND_PATH_DENIED`、`ACCESS_DEFEND_DENIED` | `PROTECTED_PATH_*`、`PATH_GROUP_*` |
| `CROSS_ACCESS_DENIED` | `ORIGIN_NOT_ALLOWED`、`ORIGIN_INVALID` |
| `ACCESS_DENIED` | `CLIENT_IP_*`、`REMOTE_IP_*` |
| `ACCESS` | `PASSED` |
| `CROSS_ACCESS` | `CROSS_ORIGIN` |
| `IGNORE_PATH_ACCESS` | `IGNORED_PATH` |
| `IGNORE_PATH_CROSS_ACCESS` | `IGNORED_PATH_CROSS_ORIGIN` |

`getStats()` 已移除，由應用程式依每次的 `FirewallResult` 記錄監控。監控範例的標籤已從 `result` 改為 `allowed`、`reason`、`rule_set`，請連同應用程式一起更新圖表與告警。

## 升級前先調整舊規則

升級前請移除所有 `regex:` 規則。任何清單仍含 `regex:` 時都會報錯，執行期間的無效更新會整批取消。

| 原本的需求 | 新設定 |
|---|---|
| 匹配用戶端 IP 網段 | `allowed-client-ips: [192.168.3.0/24]` |
| 允許 localhost 和所有層級的子網域，連接埠不限 | `allowed-origins: ["localhost:*", "**.localhost:*"]` |
| 允許指定來源 IP 主機，連接埠不限 | `allowed-origins: ["127.0.0.1:*"]` |

跨來源清單比對的是 Origin 中的主機與連接埠，用戶端 IP 規則則比對請求來源。若舊跨來源規則用正規表示式允許整段 IP，請在跨來源清單明列實際要允許的主機。

## 路徑比對規範

`protected-paths`、`ignored-paths` 和各組 `path-groups[].paths` 共用下列語法。比對區分大小寫，必須符合整條路徑。

| 規則 | 意義 | 命中 | 未命中 |
|---|---|---|---|
| `/admin` | 完全相同的字串 | `/admin` | `/admin/`、`/admin/users` |
| `/admin/*` | 一個非空區段 | `/admin/users` | `/admin/`、`/admin/users/1` |
| `/api/*/orders/*` | 每個星號各匹配一個區段 | `/api/v1/orders/42` | `/api//orders/42` |
| `/admin/**` | 包含自身和所有子路徑 | `/admin`、`/admin/`、`/admin/users/1` | `/administrator`、`/x/admin` |
| `/files/*/**` | 先匹配一層，再允許任意深度 | `/files/a`、`/files/a/b` | `/files`、`/files/` |
| `/**` | 所有絕對路徑 | `/`、`/a/b` | 空字串、相對路徑 |
| `/**/*.js` | 任意層級的最後一個副檔名 | `/app.js`、`/a/app.min.js`、`/.js` | `/app.JS`、`/app.js.map` |

- 每條規則都必須以 `/` 開頭，前後不能有空白，也不能含有連續斜線、`;`、`\`、`%`、控制字元，以及 `.` 和 `..` 區段。請寫解碼後的路徑。單星號 `*` 必須獨立占一個區段，不會跨越 `/`。精確規則與單星號規則會區分結尾有無斜線。
- 雙星號 `**` 只能放在最後一個區段，唯一例外是 `/**/*.ext`。這種寫法只接受一個非空副檔名，不能含句點、斜線或星號。`/a/**/b`、`/swagger-*`、`/*.js`、`/**/*.tar.gz` 都無效。規則中也不能含有 `?` 或 `#`。
- 請傳入未解碼的請求路徑，排除應用程式的根路徑、查詢參數與片段。套件會解碼一次，因此 `/%61dmin` 會命中 `/admin`。有規則用到路徑時，含 `;`、`\`、`//`、`.` 和 `..` 區段、控制字元、`%2F`、`%25` 或格式錯誤編碼的請求會以 `PATH_INVALID` 拒絕。`null`、空字串、沒有以 `/` 開頭，或含有 `?`、`#` 的路徑也會拒絕。
- 精確字串使用集合查找，萬用路徑與副檔名使用 Radix Tree（壓縮前綴樹）。同一份清單命中任一條即可。多個適用的路徑群組仍須全部通過，宣告順序不會改變結果。

```yaml
firewall:
  rules:
    local:
      protected-paths:
        - "/admin/**"
        - "/api/*/orders/*"
      ignored-paths:
        - "/health"
        - "/**/*.css"
        - "/**/*.js"
```

**舊規則遷移**時，可將 `regex:^/admin(/.*)?$` 改成 `/admin/**`。多個副檔名請拆成多條規則，或明列檔案。Swagger 路徑可分別列出 `/swagger-ui.html` 和 `/swagger-ui/**`。原先搜尋任意子字串的規則需要逐條確認，套件不會自動轉換。

`/reports/*` 同時接受 `/reports/123` 和 `/reports/latest`。若原規則限定純數字，請在路由器或應用程式中保留數字驗證，避免放寬允許範圍。

## 網域規則

主機名稱不區分大小寫。YAML 中的萬用字元請加引號。

| 規則 | 可匹配的主機 |
|---|---|
| `example.com` | 僅限 `example.com` |
| `*.example.com` | 僅一層，例如 `api.example.com` |
| `**.example.com` | 一層以上，例如 `api.example.com` 和 `dev.api.example.com` |
| `*.example.com:8080` | 一層子網域，且明列連接埠 8080 |
| `*.example.com:*` | 一層子網域，允許省略或明列任意連接埠 |
| `https://example.com` | 僅限 HTTPS 的 `example.com`，省略連接埠與 443 視為相同 |

**特別注意：沒有設定 `allowed-origins` 或清單為空時，不檢查跨來源。** 兩種萬用字元都不包含 `example.com` 本身。不含協定的規則同時接受 HTTP 和 HTTPS。未指定協定和連接埠的清單項目只匹配沒有明列連接埠的來源。相同來源的判斷仍會先比較通訊協定、主機及有效連接埠。Origin 必須包含通訊協定，只有 `ui.example:8443` 會視為格式錯誤。

## 設定範例

```yaml
firewall:
  rules:
    local:
      blocked-client-ips: [192.168.1.128/25]
      path-groups:
        - paths: [/reports, '/reports/*']
          methods: [GET, HEAD]
          allowed-client-ips: [192.168.1.0/24]
        - paths: [/reports]
          methods: [POST]
          allowed-client-ips: [192.168.2.0/24]
          allowed-remote-ips: [10.1.0.0/16]
        - paths: [/admin]
          allowed-client-ips: ['2001:db8::/32']
```

所有用戶端與直接連線來源的 IP 清單都可混用固定 IP 和 CIDR。網段請寫成 `192.168.1.0/24`，`cidr:` 前綴已移除，載入時會報錯。固定 IP、`/32` 和 `/128` 使用集合查詢，其餘網段使用二進位前綴樹。請傳入不含連接埠、方括號或區域識別碼的 IP。IPv4 映射的 IPv6 位址以 IPv6 比對。

以上設定對請求的影響如下。

| 請求 | 通過條件 |
|---|---|
| `GET /reports`、`HEAD /reports/123` | 用戶端位於 `192.168.1.0/24`，且未命中全域封鎖網段 |
| `POST /reports` | 用戶端位於 `192.168.2.0/24`，且直接連線來源位於 `10.1.0.0/16` |
| `DELETE /reports` | 方法未列入清單，拒絕 |
| `/admin` | 所有方法都要求用戶端位於 `2001:db8::/32` |

## 全域規則和群組的優先序

先查全域 IP 黑名單，再查全域 IP 白名單，接著檢查共用的 `protected-paths`，最後檢查適用的 `path-groups`。任一步拒絕就立即回傳。群組只能進一步限縮存取範圍，無法放寬全域限制。多個群組同時適用時要全部通過，與宣告順序無關。每組具名規則中的群組都遵循相同順序。

```yaml
firewall:
  rules:
    local:
      blocked-client-ips: [192.168.1.9]
      allowed-client-ips: [192.168.0.0/16]
      path-groups:
        - paths: [/reports]
          methods: [GET]
          allowed-client-ips: [192.168.1.0/24, 203.0.113.7]
```

以未帶 `Origin` 的 `GET /reports` 為例。

| 用戶端 IP | 全域檢查 | 群組檢查 | 結果 |
|---|---|---|---|
| `192.168.1.9` | 命中黑名單 | 未執行 | `CLIENT_IP_BLOCKED` |
| `203.0.113.7` | 不在白名單 | 未執行 | `CLIENT_IP_NOT_ALLOWED` |
| `192.168.2.8` | 通過 | 不在白名單 | `PATH_GROUP_CLIENT_IP_NOT_ALLOWED` |
| `192.168.1.8` | 通過 | 通過 | `PASSED` |

同一個 `192.168.1.8` 若改用 `POST /reports`，因群組只列出 `GET`，會收到 `PATH_GROUP_METHOD_NOT_ALLOWED`。沒有命中群組的路徑仍要通過全域檢查。

## 判斷結果

**不相容變更。** `parse()` 改為回傳 `FirewallResult`，不再是 `int`。`FirewallType` 已移除。

```java
FirewallResult result = service.parse(request);
if (!result.allowed()) {
    log.warn("Denied: {} {}", result.reason(), result.ruleSetName());
    // Denied: CLIENT_IP_BLOCKED cloud
}
```

- `allowed()`：請求是否通過
- `reason()`：原因，型別為 `FirewallReason`
- `ruleSetName()`：造成結果的規則組，例如 `local`、`cloud`。無法歸於單一規則組時為 `null`

| `reason()` | 意義 | `ruleSetName()` |
|---|---|---|
| `PASSED` | 所有檢查通過 | `null` |
| `CROSS_ORIGIN` | 允許的跨來源請求 | 允許該來源的規則組 |
| `IGNORED_PATH` | 允許的忽略路徑請求 | 宣告該路徑的規則組 |
| `IGNORED_PATH_CROSS_ORIGIN` | 允許的忽略路徑跨來源請求 | 宣告該路徑的規則組 |
| `CLIENT_IP_INVALID`、`REMOTE_IP_INVALID` | 有設定封鎖名單，但缺少 IP 或無法辨識 | `null` |
| `CLIENT_IP_BLOCKED`、`REMOTE_IP_BLOCKED` | IP 在封鎖名單中 | 封鎖該位址的規則組 |
| `CLIENT_IP_NOT_ALLOWED`、`REMOTE_IP_NOT_ALLOWED` | IP 不在全域白名單 | 只有一組設定這份白名單時為該組，否則為 `null` |
| `PATH_INVALID` | 缺少路徑、格式錯誤或寫法有歧義 | `null` |
| `PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED`、`PROTECTED_PATH_REMOTE_IP_NOT_ALLOWED` | IP 不可存取受保護路徑 | 宣告該路徑的規則組 |
| `PATH_GROUP_METHOD_NOT_ALLOWED` | 缺少方法或方法未列出 | 符合路徑的群組所屬規則組，來自多組時為 `null` |
| `PATH_GROUP_CLIENT_IP_NOT_ALLOWED`、`PATH_GROUP_REMOTE_IP_NOT_ALLOWED` | IP 未通過路徑群組 | 第一個拒絕的群組所屬規則組 |
| `ORIGIN_NOT_ALLOWED` | 來源不在清單中 | `null` |
| `ORIGIN_INVALID` | Origin 標頭格式錯誤 | `null` |

多個規則組都有符合的規則時，回報第一個。用同名取代規則組時，順序不變。

## 接入與相容性

```java
var firewallRequest = new FirewallRequest(request.getMethod(), path, url, origin, clientIp, remoteIp);
FirewallResult result = firewallService.parse(firewallRequest);
```

- `FirewallRequest` 的第一個欄位是 HTTP 方法。缺少方法時會拒絕有方法限制的路徑。
- 每組至少要有一個路徑，符合其中一個即可。方法區分大小寫。若命中的群組有指定方法，請求必須符合至少一個列出的方法。需要 `HEAD` 或 `OPTIONS` 時請明列。
- 省略 `methods` 的群組適用於所有方法。多組同時適用時，每組都要通過。擇一允許的 IP 請放在同一清單。已設定的清單不可為空。兩種 IP 清單都有設定時，兩者都要符合。兩者都未設定時，整組拒絕。
- 全域 IP 與 `protected-paths` 規則優先。方法或群組拒絕的原因為 `PATH_GROUP_*`。`ignored-paths` 不會略過前面的檢查。
- 不同名稱的規則會追加群組。`add(名稱, properties)` 或 `add(map)` 會取代同名規則並重新合併，其他名稱的規則保留。`remove(名稱)` 會移除該組規則並重新合併，名稱不存在時回傳 `false`。名稱請固定，每次更新都換新名稱會不斷累積。白名單的最後一筆被移除後，該限制就會解除。`prepareRules()`、`replaceRules()` 和 `reset()` 已移除，請改用 `add` 和 `remove`。如需在交易提交前驗證，可先呼叫 `new FirewallService().add(名稱, properties)`，規則無效會丟出例外。`addRules()` 已移除，請改用 `add`，每個來源各用一個名稱。

## 監控

Firewall 不保留計數，由應用程式記錄每個請求的結果，因此監控數據和回傳結果一致。Firewall JAR 不依賴 Micrometer。使用 Micrometer 時，請將 [FirewallMetrics.java](FirewallMetrics.java) 複製到應用程式的監控 package，並加上 package 宣告。每個請求的結果記錄一次。

```java
FirewallMetrics metrics = new FirewallMetrics(registry);
metrics.record(firewallService.parse(request));
```

範例以 `firewall.requests` 記錄，標籤為 `allowed`、`reason`、`rule_set`，沒有規則組名稱時填 `none`。規則組名稱請固定，每個名稱都會增加時間序列。以下 Grafana 查詢依原因和規則組顯示每秒拒絕次數。

```promql
sum by (reason, rule_set) (rate(firewall_requests_total{allowed="false"}[$__rate_interval]))
```
