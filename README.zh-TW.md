# Firewall

English ｜ 繁體中文

**發現異常 IP 時，不必重新啟動服務就能封鎖。**
Firewall 是 Java 請求防火牆函式庫，依 IP、路徑、HTTP 方法和請求來源判斷每個請求能否通過，並告訴你原因。規則可在服務執行中更新。

```java
FirewallProperties emergency = new FirewallProperties();
emergency.setBlockedClientIps(new String[]{"203.0.113.0/24"});
firewallService.add("emergency", emergency);
// 之後來自 203.0.113.8 的請求會被判定為 CLIENT_IP_BLOCKED，規則組為 emergency
```

## 介紹

### 使用情境

#### 半夜有異常網段大量呼叫 API

改設定、重新部署、等服務重啟，這段時間請求仍不斷進來。事先接好更新入口後，只要送出一組緊急規則，就能封鎖該網段或暫時關閉受影響的 API，狀況解除後再移除，原有規則不受影響。見「線上即時更新規則」。

#### 管理後台只開放公司網路

即使帳號密碼外洩，來自外部網路的請求也會被拒絕。以下設定要求使用者位於公司網段，**而且**請求必須經過指定的閘道，繞過閘道直接連線也會被拒絕。

```yaml
firewall:
  rules:
    admin:
      protected-paths: ["/admin/**", "/actuator/**"]
      protected-path-client-ips: [10.20.0.0/16]
      protected-path-remote-ips: [10.0.0.10]
```

#### 付款通知只接受合作廠商呼叫

回呼網址必須對外公開，但只有廠商需要使用。以下設定只接受廠商網段發出的 POST，其他 API 不受影響。

```yaml
firewall:
  rules:
    partner:
      path-groups:
        - paths: [/api/payment/callback]
          methods: [POST]
          allowed-client-ips: [198.51.100.0/24]
```

#### 客戶回報 403，卻查不到是誰擋的

每次判斷都會回傳原因和造成結果的規則組，寫入日誌後就能知道該檢查哪一段設定。

```text
Denied: PATH_GROUP_CLIENT_IP_NOT_ALLOWED partner
```

#### 存取規則散落在各處，改一條要找好幾個地方

IP 限制寫在 Nginx，路徑檢查寫在程式，跨來源設定又在另一個檔案。將這些規則集中到 `application.yml` 或 Java 設定，由同一個入口檢查，並可用具名規則組分開管理共用規則與環境專用規則。

#### 封鎖名單越來越長

名單累積到數萬筆時，逐條比對會拖慢每個請求。固定位址與 CIDR 都有索引，10 萬條 CIDR 查一個 IP 約需 0.14 微秒。見「效能」。

### 是否適合你

| 適合 | 請改用其他工具 |
|---|---|
| 規則需要依應用程式的路徑和 HTTP 方法設定 | 流量型 DDoS：在 CDN 或網路層阻擋 |
| 規則由你的管理後台或資料庫控制，需要立即生效 | 限制呼叫頻率：使用限流工具 |
| 需要知道每個請求被拒絕的原因 | 辨識使用者身分與權限：使用登入與授權框架 |
| 不想為了 IP 規則另外架設服務 | 檢查請求內容，例如 SQL injection：使用 WAF |

### 運作方式

1. 從 `application.yml` 或 Java 載入一個或多個具名規則組，全部同時生效。
2. 你的 filter 將請求交給 `FirewallService.parse()`。
3. 你的程式依回傳的 `FirewallResult` 放行或拒絕。

本函式庫只做判斷，不會自行攔截請求或回應 HTTP 403。

### 支援的規則

| 用途 | 設定名稱 |
|---|---|
| 只允許指定 IP | `allowed-client-ips`、`allowed-remote-ips` |
| 封鎖指定 IP | `blocked-client-ips`、`blocked-remote-ips` |
| 限制敏感路徑的來源 IP | `protected-paths`、`protected-path-client-ips`、`protected-path-remote-ips` |
| 依路徑和 HTTP 方法分別限制 IP | `path-groups` |
| 限制跨來源請求 | `allowed-origins` |
| 標記通過檢查後需特別處理的路徑 | `ignored-paths` |

client IP 是終端使用者的位址，remote IP 是直接連線到服務的位址，例如 Nginx 或 API Gateway。

### 目錄

- **認識 Firewall**：使用情境 · 是否適合你 · 運作方式 · 支援的規則
- **開始使用**：環境需求 · 安裝 · 快速開始
- **線上維運**：線上即時更新規則 · 監控 · 效能
- **規則參考**：規則格式 · 完整範例 · 規則說明 · 判斷順序 · 判斷結果
- **其他**：進階用法 · 升級到 3.0 · 範例與文件

## 線上即時更新規則

`FirewallService` 可以在執行中新增、取代或移除規則組，之後開始的判斷立即採用新規則。

```java
// 封鎖異常網段，並暫時關閉匯出 API
FirewallProperties emergency = new FirewallProperties();
emergency.setBlockedClientIps(new String[]{"203.0.113.0/24"});
emergency.setPathGroups(new FirewallProperties.PathGroup[]{
        new FirewallProperties.PathGroup(new String[]{"/api/export/**"}, null, null, null)
});
firewallService.add("emergency", emergency);

// 狀況解除後移除，原有規則不受影響
firewallService.remove("emergency");
```

| 線上需求 | 做法 |
|---|---|
| 封鎖異常 IP 或網段 | 設定 `blockedClientIps` |
| 暫時關閉某個 API | 設定只有路徑的 `PathGroup`，拒絕所有請求 |
| 某個 API 只留給內部使用 | 設定 `PathGroup` 的路徑和允許的 IP |
| 調整緊急規則 | 用同一名稱再次呼叫 `add()`，內容會整組取代，請傳入完整清單 |
| 解除緊急規則 | 呼叫 `remove("emergency")` |

- **不影響其他規則**：緊急規則放在獨立的規則組，新增和移除都不會動到 `application.yml` 載入的規則。
- **寫錯不會生效**：規則無效時拋出 `IllegalArgumentException`，原有規則繼續運作。
- **更新不會中途切換**：進行中的判斷沿用開始時的規則，之後的判斷使用新規則。

使用前請先準備好：

- **事先接好 filter 和更新入口。** 入口可以是管理 API、資料庫輪詢或訊息通知，由你的應用程式提供，並且只開放給管理者。
- **自行保存並同步規則。** `add()` 只更新目前這個服務實例的記憶體，重新啟動後就會消失。有多個實例時，每個都要更新。
- **確認有傳入用戶端 IP。** 啟用用戶端封鎖名單後，缺少或無法辨識用戶端 IP 的請求也會被拒絕。

更新規則的完整說明見「執行期新增規則」。

## 效能

**有 10 萬條 CIDR 規則時，查一個 IP 約需 0.14 微秒，單執行緒約 730 萬 RPS。** 以下只測 Java 方法，不含 HTTP 和資料庫，不能換算成服務的請求處理量。

表中的 **RPS** 是每秒可完成的方法呼叫次數，不是 HTTP 服務的 RPS。

### 各項操作的速度

單執行緒，數值為三輪平均。

| 操作 | 每次耗時 | RPS |
|---|---:|---:|
| 檢查全域 IP 規則 | 約 0.09 微秒 | 約 1,070 萬 |
| 檢查路徑群組和請求來源 | 約 0.37 微秒 | 約 270 萬 |
| 執行中取代一個單一 IP 的規則組 | 約 0.48 微秒 | 約 210 萬 |

8 個執行緒同時檢查路徑群組和請求來源時，合計約 1,630 萬 RPS。更新耗時會隨規則數量增加。

### 10 萬條 CIDR 的查詢時間

同一批 IPv4 /26 規則，單執行緒，**時間越短、RPS 越高越好**。

| 實作 | 原本耗時 | 原本 RPS | 外加索引耗時 | 外加索引 RPS | 原本的查找方式 |
|---|---:|---:|---:|---:|---|
| **Firewall** | **0.14 微秒** | **約 730 萬** | 不需要 | 不需要 | 內建前綴樹 |
| Jetty Util 12.0.35 | 1,230 微秒 | 816 | 0.39 微秒 | 約 258 萬 | 逐條比對 |
| Spring Security 6.5.10 | 7,400 微秒 | 135 | 1.9 微秒 | 約 54 萬 | 逐條比對 |
| Guardian Core 1.11.0 | 21,000 微秒 | 48 | 6.0 微秒 | 約 17 萬 | 逐條比對 |
| jCasbin 1.99.0 | 58,000 微秒 | 17 | 16 微秒 | 約 6 萬 | 逐條執行策略運算式 |

差距主要來自有沒有索引，不代表框架整體快慢。外加的索引由測試程式提供，只適用這批資料，也只測一輪，請只看數量級。

### 同樣使用前綴樹時

與 IPAddress 5.5.1 的 `IPv4AddressTrie` 比較，同樣是 10 萬條 IPv4 /26。

| 項目 | Firewall | IPv4AddressTrie | 差距 |
|---|---:|---:|---|
| 查詢一個 IP 字串 | 0.10 微秒 | 0.41 微秒 | 約 4.2 倍 |
| 查詢 RPS | 約 1,026 萬 | 約 246 萬 | 約 4.2 倍 |
| 建立索引 | 19 毫秒 | 107 毫秒 | 約 5.5 倍 |
| 索引占用記憶體 | 4.9 MiB | 110.7 MiB | 約 23 倍 |

`IPv4AddressTrie` 會保留可取回的位址物件，功能較多。改用數值建立索引時，記憶體可降到 50.3 MiB。

### 如何看待這些數字

- 測試環境為 i9-13900HX、JDK 21、JMH 1.37，測試日期為 2026-12-26 和 27。各表分開執行，請勿跨表比較。
- 數據來自 3.0 開發期間的版本。之後加入的路徑解碼和 IP 有效性檢查會增加判斷成本，尚未重測。
- 測試條件、逐輪數據和重跑方式：直接呼叫 Java 的效能比較（`benchmark/direct.zh-TW.md`） · 前綴樹比較（`benchmark/trie.zh-TW.md`）

## 環境需求

### Java 與 Spring 相容性

| Firewall 版本 | 最低 Java | Spring Boot（選用） | Spring Framework | 建置用 Spring Boot |
|---|---|---|---|---|
| 4.0.0-RELEASE | 17 | 3.x、4.x | 6.x、7.x | 4.2.1 |
| 3.0.0-RELEASE | 17 | 3.x、4.x | 6.x、7.x | 3.5.16 |

4.0.0 改用 Spring Boot 4 建置，API 和設定方式與 3.0.0 相同。

目前只維護 3.0.0 以上的版本。測試已在 Java 17 搭配 Spring Boot 3.0.0、3.5.16、4.0.11 和 4.2.1 執行，唯一的差異是 4.2.1 接受空白規則組，見「具名規則組」。

- **不使用 Spring**：建立 `FirewallService`，再用 `add("local", properties)` 傳入名稱和 `FirewallProperties`。核心 API 只需要 Java 17，沒有執行期依賴。
- **使用 Spring Boot**：要使用 `@EnableFirewall` 並從 `application.yml` 載入規則，請在應用程式加入 Spring Boot starter。本函式庫不會帶入 Spring Boot，版本由你的應用程式決定。

### 使用限制

- **Java 8 和 11 無法載入。** 本函式庫以 Java 17 為目標編譯。
- **filter 由你提供。** 本函式庫不依賴 Servlet API，只接收 HTTP 方法、路徑、IP 等字串。filter 範例使用 `jakarta.servlet`，其他 Web 框架請在自己的攔截器中傳入相同的值。
- **規則只存在單一實例的記憶體。** 執行中的變更在重新啟動後會消失，也不會同步到其他實例。
- **反向代理範例適用於內嵌 Tomcat。** 其他伺服器需要自行保存直接連線端的位址。

## 安裝

```xml
<dependency>
    <groupId>io.github.babyblue94520</groupId>
    <artifactId>firewall</artifactId>
    <version>4.0.0-RELEASE</version>
</dependency>
```

4.0.0-RELEASE 已發布至 Maven Central。

## 快速開始

### 1. 在 `application.yml` 加入規則

```yaml
firewall:
  rules:
    local:
      allowed-client-ips:
        - 127.0.0.1
        - 192.168.0.0/16

      ignored-paths:
        - /
        - "/**/*.html"
        - "/**/*.js"
        - "/**/*.css"
        - "/**/*.png"
        - "/**/*.jpg"
        - "/**/*.svg"
        - "/**/*.woff2"
```

### 2. 啟用防火牆設定

```java
import pers.clare.firewall.EnableFirewall;

@EnableFirewall
public class Application {
}
```

### 3. 在 filter 中判斷請求

規則和請求要使用相同的路徑格式。範例使用相對於應用程式 context 的路徑，因此 context 為 `/app` 時，`/app/admin` 會以 `/admin` 檢查。如果路由器會改寫路徑，請傳入改寫後、未解碼的路徑。

`clientIp` 必須是單一位址。只能透過框架的受信任代理設定從 `X-Forwarded-For` 取得，否則呼叫者可以自行指定位址，藉此通過白名單或避開封鎖名單。直接傳入 `8.8.8.8, 10.0.0.1` 這類原始標頭值時，只要有設定用戶端白名單或封鎖名單就會被拒絕。

```java
import org.springframework.beans.factory.annotation.Autowired;
import pers.clare.firewall.vo.FirewallRequest;
import pers.clare.firewall.service.FirewallService;

public class DemoFilter implements Filter {
    @Autowired
    private FirewallService firewallService;

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
        HttpServletRequest request = (HttpServletRequest) req;
        HttpServletResponse response = (HttpServletResponse) res;

        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (path.isEmpty()) path = "/";
        String url = request.getRequestURL().toString();
        String origin = request.getHeader("Origin");
        String clientIp = WebUtil.getClientIp(request);
        String remoteIp = request.getRemoteAddr(); // 前面有代理時，改用步驟 4 的 peerAddress

        var firewallRequest = new FirewallRequest(request.getMethod(), path, url, origin, clientIp, remoteIp);
        if (!firewallService.parse(firewallRequest).allowed()) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return;
        }

        chain.doFilter(req, res);
    }
}
```

### 4. 服務前面有反向代理時

> **`getRemoteAddr()` 不一定是直接連線端。** 啟用轉發標頭處理後，它回傳的是用戶端 IP，不再是代理的位址，`allowed-remote-ips` 和 `protected-path-remote-ips` 等規則會連經過代理的正常請求也一起拒絕。在 Kubernetes 等雲端平台上，Spring Boot 會自動啟用這項處理，因此應用程式部署後的行為可能和本機不同。

請用 Tomcat valve 保存直接連線端的位址，`remoteIp` 一律讀取保存的值。不論 `server.forward-headers-strategy` 怎麼設定，這個值都不會被改掉。以下適用於 Spring Boot 4 內嵌 Tomcat，Spring Boot 3 請改為匯入 `org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory`。

請使用 `getPeerAddr()`，不要用 `getRemoteAddr()`。Spring Boot 4.2 會在你的 valve 執行前先處理轉發標頭，此時 `getRemoteAddr()` 已經是用戶端 IP。將這個類別註冊為 bean：

```java
import jakarta.servlet.ServletException;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
public class PeerAddressCustomizer implements WebServerFactoryCustomizer<TomcatServletWebServerFactory> {
    @Override
    public void customize(TomcatServletWebServerFactory factory) {
        factory.addEngineValves(new PeerAddressValve());
    }

    static class PeerAddressValve extends ValveBase {
        PeerAddressValve() {
            super(true);
        }

        @Override
        public void invoke(Request request, Response response) throws IOException, ServletException {
            request.setAttribute("peerAddress", request.getPeerAddr());
            getNext().invoke(request, response);
        }
    }
}
```

用戶端 IP 交給 Tomcat 解析，並且只列出自己的代理：

```yaml
server:
  forward-headers-strategy: native
  tomcat:
    remoteip:
      internal-proxies: 10\.0\.0\.10  # 正規表示式，只列受信任的代理
```

在 filter 中分別取用兩個值：

```java
String clientIp = request.getRemoteAddr();                          // 由 Tomcat 解析
String remoteIp = (String) request.getAttribute("peerAddress");     // 直接連線端
```

- 請明確設定 `internal-proxies`。預設會信任所有私有位址，任何內網機器都能自行填寫 `X-Forwarded-For`。
- 使用 IP 規則時，避免採用 `forward-headers-strategy: framework`。它會直接採用標頭中的第一個位址，不檢查是誰送來的。除非代理會覆寫這個標頭，否則呼叫者可以自行指定用戶端 IP。
- 設定 `forward-headers-strategy: none` 時，`peerAddress` 照樣可用，但 `getRemoteAddr()` 會是代理的位址，請自行解析 `clientIp`。
- 如果漏了註冊 bean，`peerAddress` 會是 `null`，有設定直接連線 IP 白名單的規則會拒絕請求。
- `peerAddress` 是最後一段連線的位址。NAT、Kubernetes Service 或四層負載平衡器可能在連線抵達前就換掉代理的位址。設定白名單前，請先在正式環境記錄實際看到的值。
- 這個 bean 只適用於內嵌 Tomcat。使用外部 Tomcat 時，請在 `server.xml` 設定 valve，並放在 `RemoteIpValve` 之前。使用其他伺服器時，請在套用轉發標頭之前保存位址。

## 規則格式

> **特別注意：空白名單等於全部放行。** `allowed-client-ips: []` 和 `allowed-remote-ips: []` 與沒有設定相同。`protected-path-remote-ips` 為空時，不檢查直接連線 IP。這些情況都不會報錯，因此從資料庫載入規則時，請先確認筆數不是 0，再呼叫 `add()`。其他規則組在同類清單中的項目仍然有效。`protected-path-client-ips` 為空時會拒絕所有用戶端，`path-groups` 內的空 IP 清單則會報錯。

| 清單 | 可用語法 |
|---|---|
| 用戶端 IP 與直接連線 IP | IPv4、IPv6 位址或 CIDR 網段 |
| 跨來源網域 | 完整主機名稱、`*.` 或 `**.` 後綴規則，可加 `http://` 或 `https://`，以及連接埠或 `:*` |
| 路徑 | 完整路徑、整段萬用字元、子路徑和副檔名（見「路徑比對規則」） |
| HTTP 方法 | 完整名稱，區分大小寫 |

**不相容的設定變更。** 升級前請移除所有 `regex:` 規則。
任何清單仍含 `regex:` 時都會被拒絕。

### 固定位址

```yaml
firewall:
  rules:
    local:
      allowed-client-ips:
        - 127.0.0.1
        - 172.16.0.23
```

### 路徑比對規則

`protected-paths`、`ignored-paths` 和每個 `path-groups[].paths` 清單都使用相同語法。
規則必須符合整個路徑，並區分大小寫。

| 規則 | 意義 | 符合 | 不符合 |
|---|---|---|---|
| `/admin` | 完全相同 | `/admin` | `/admin/`、`/admin/users` |
| `/admin/*` | 一個非空區段 | `/admin/users` | `/admin/`、`/admin/users/1` |
| `/api/*/orders/*` | 每個星號對應一個區段 | `/api/v1/orders/42` | `/api//orders/42` |
| `/admin/**` | 自身與所有子路徑 | `/admin`、`/admin/`、`/admin/users/1` | `/administrator`、`/x/admin` |
| `/files/*/**` | 一個區段，後面可再接零或多個 | `/files/a`、`/files/a/b` | `/files`、`/files/` |
| `/**` | 任何絕對路徑 | `/`、`/a/b` | 空路徑或相對路徑 |
| `/**/*.js` | 任何層級的最後一個副檔名 | `/app.js`、`/a/app.min.js`、`/.js` | `/app.JS`、`/app.js.map` |

- 每條規則都必須以斜線開頭，前後不能有空白。規則不能含有連續斜線、`;`、`\`、`%`、控制字元，以及 `.` 和 `..` 區段。請寫 `/a b`，不要寫 `/a%20b`。單一 `*` 必須佔滿整個區段，且不會跨越斜線。完整路徑和單一區段規則會區分結尾有無斜線。
- `**` 必須是最後一個區段，唯一例外是 `/**/*.ext`。這種寫法只接受一個非空副檔名，不能包含點、斜線或星號。`/a/**/b`、`/swagger-*`、`/*.js`、`/**/*.tar.gz` 都無效。含有 `?` 或 `#` 的規則也會被拒絕。
- 請傳入未解碼的請求路徑，例如 `getRequestURI()` 的值，並去除 context path、查詢字串和片段。函式庫會解碼一次，因此 `/%61dmin` 符合規則 `/admin`。請勿自行先解碼。
- 任一規則組設定了 `protected-paths`、`path-groups` 或 `ignored-paths` 時，各伺服器可能有不同解讀的路徑會以 `PATH_INVALID` 拒絕。包括 `;`、`\`、`//`、`.` 和 `..` 區段、控制字元、`%2F`、`%25`，以及格式錯誤的編碼或 UTF-8。因此含有 `;jsessionid=` 的網址也會被拒絕。路徑為 null 或空字串、沒有以斜線開頭（包括 `*`），或含有 `?`、`#` 時，同樣會被拒絕。
- `/**/*.js` 這類副檔名規則也符合 `/users/bob.js`，而 `/users/{id}` 這類路由可能會處理它。如果 filter 遇到 `IGNORED_PATH` 就略過登入，請改為忽略 `/assets/**` 等靜態目錄。
- 固定字串用集合查找，萬用字元路徑和副檔名用壓縮的 radix tree 索引。同一份清單中，符合任一條即可。多個適用的路徑群組則必須全部通過。規則順序不影響優先權。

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

**從 regex 遷移。** 將 `regex:^/admin(/.*)?$` 改為 `/admin/**`。
每個副檔名各寫一條規則，或列出固定檔案。Swagger 路由請明確列出，例如 `/swagger-ui.html` 和 `/swagger-ui/**`。
`/reports/*` 同時接受 `/reports/123` 和 `/reports/latest`。如果舊規則限定數字，請先在路由器或應用程式檢查這個條件，再依賴比對結果。原本搜尋部分字串的規則請逐條確認。不提供自動轉換。

### IP 清單中的 CIDR

```yaml
firewall:
  rules:
    local:
      allowed-client-ips: [192.168.1.0/24, '2001:db8::/48', 203.0.113.7]
      blocked-client-ips: [192.168.1.128/25]
```

網段請寫成 `192.168.1.0/24`。`cidr:` 前綴已移除，啟動時會被拒絕。所有用戶端和直接連線 IP 清單都接受 CIDR，執行期用 `service.add(name, properties)` 更新時也一樣。固定位址和 CIDR 可以放在同一份清單。

- 網段只看網路位元，所以 `192.168.1.7/24` 和 `192.168.1.0/24` 代表同一個網段。無效的網段會使整次更新被拒絕。
- 規則請寫數字位址，不含連接埠、方括號或 zone ID。
- 白名單採嚴格比對。帶有連接埠、方括號、zone ID 或前後空白的位址一律不符合，IPv4 對應的 IPv6 位址仍視為 IPv6。
- 封鎖名單會先移除上述附加內容，並將 `::ffff:192.0.2.1` 這類 IPv4 對應的 IPv6 位址再與 IPv4 規則比對。有設定封鎖名單時，缺少位址或處理後仍不是 IP 位址的值，會以 `CLIENT_IP_INVALID` 或 `REMOTE_IP_INVALID` 拒絕，因為它可能就是被封鎖的位址。
- 固定位址（含 `/32` 和 `/128`）用集合查找，較短的網段分別使用 IPv4 和 IPv6 二元 trie。同一個 IPv6 位址的不同寫法會視為相同。

## 完整規則範例

```yaml
firewall:
  rules:
    local:
      allowed-client-ips:
        - 127.0.0.1
        - 192.168.0.0/16

      allowed-remote-ips:
        - 10.0.0.10
        - 172.16.0.0/16

      blocked-client-ips:
        - 203.0.113.10
        - 8.8.8.0/24

      blocked-remote-ips:
        - 198.51.100.100

      protected-paths:
        - /actuator/env
        - /actuator/metrics
        - /swagger-ui.html
        - "/swagger-ui/**"
        - "/swagger-resources/**"
        - "/admin/**"

      protected-path-client-ips:
        - 127.0.0.1
        - 192.168.1.0/24

      protected-path-remote-ips:
        - 10.0.0.10
        - 172.16.10.0/24

      path-groups:
        - paths: [/reports]
          methods: [GET, HEAD]
          allowed-client-ips: [192.168.2.0/24]
        - paths: [/reports]
          methods: [POST]
          allowed-client-ips: [192.168.3.0/24]
          allowed-remote-ips: [10.0.0.10]

      ignored-paths:
        - /
        - /csrf
        - /v2/api-docs
        - "/**/*.html"
        - "/**/*.js"
        - "/**/*.css"
        - "/**/*.ico"
        - "/**/*.png"
        - "/**/*.jpg"
        - "/**/*.svg"
        - "/**/*.woff2"
        - "/**/*.json"
        - "/actuator/**"

      allowed-origins:
        - localhost:8080
        - example.com
        - "*.example.com"

    cloud:
      allowed-origins:
        - qa.example.com
      ignored-paths:
        - /health
```

## 規則說明

### 1. `allowed-client-ips`

設定哪些**用戶端 IP** 可以存取系統。

- 沒有設定時，預設允許所有用戶端 IP。
- 有設定時，不在清單內的用戶端 IP 回傳 `CLIENT_IP_NOT_ALLOWED`。
- 只要設定了 IP 白名單，請求就必須提供非空白的位址。直接連線 IP 和受保護路徑的白名單也是如此。

範例：

```yaml
firewall:
  rules:
    local:
      allowed-client-ips:
        - 127.0.0.1
        - 192.168.0.0/24
```

### 2. `allowed-remote-ips`

服務位於反向代理、閘道或負載平衡器後方時，設定哪些**直接連線 IP** 可以存取。

- `clientIp` 通常是轉送過來的真實使用者 IP。
- `remoteIp` 通常是直接連線的來源，例如 Nginx、API Gateway 或 ingress。
- 即使兩個位址相同，`parse(FirewallRequest)` 仍會檢查兩組規則。有設定直接連線 IP 白名單時，缺少該位址就無法通過。

範例：

```yaml
firewall:
  rules:
    local:
      allowed-client-ips:
        - 192.168.1.0/24
      allowed-remote-ips:
        - 10.10.0.5
        - 172.20.0.0/16
```

### 3. `blocked-client-ips`

明確封鎖的**用戶端 IP**。

- 在 `allowed-client-ips` 之前檢查
- 符合時直接回傳 `CLIENT_IP_BLOCKED`

範例：

```yaml
firewall:
  rules:
    local:
      blocked-client-ips:
        - 127.0.0.2
        - 203.0.113.0/24
```

### 4. `blocked-remote-ips`

明確封鎖的**直接連線 IP**。

- 在 `allowed-remote-ips` 之前檢查
- 符合時直接回傳 `REMOTE_IP_BLOCKED`

範例：

```yaml
firewall:
  rules:
    local:
      blocked-remote-ips:
        - 10.0.0.66
        - 172.16.99.0/24
```

### 5. `protected-paths`

設定受保護路徑。  
即使請求已通過一般的允許規則，這些路徑也不會完全公開。

範例：

```yaml
firewall:
  rules:
    local:
      protected-paths:
        - /actuator/env
        - /actuator/metrics
        - /swagger-ui.html
        - "/swagger-ui/**"
        - "/swagger-resources/**"
        - "/admin/**"
```

常見用途：

- Actuator 管理端點
- Swagger UI 和 API 文件
- 內部管理工具

### 6. `protected-path-client-ips`

存取 `protected-paths` 中的路徑時，每個請求都必須符合 `protected-path-client-ips`。沒有設定或清單為空時，即使直接連線位址符合也會拒絕。如果只要檢查直接連線位址，請在 `path-groups` 新增一組，只設定 `paths` 和 `allowed-remote-ips`。

範例：

```yaml
firewall:
  rules:
    local:
      protected-paths:
        - "/admin/**"
      protected-path-client-ips:
        - 127.0.0.1
        - 192.168.10.0/24
```

### 7. `protected-path-remote-ips`

設定哪些**直接連線 IP** 可以將請求轉送到 `protected-paths`。
有設定時，除了用戶端 IP，直接連線 IP 也必須符合。

適用情境：

- 只有特定閘道節點可以存取管理端點
- 內部工具必須經過受信任的代理主機

範例：

```yaml
firewall:
  rules:
    local:
      protected-paths:
        - "/admin/**"
      protected-path-client-ips:
        - 192.168.10.0/24
      protected-path-remote-ips:
        - 10.0.0.10
        - 172.16.10.0/24
```

### 8. `ignored-paths`

通過所有防火牆檢查後，標記需要由你的 filter 特別處理的路徑。

- 一般同來源請求的結果：`IGNORED_PATH`
- 跨來源請求的結果：`IGNORED_PATH_CROSS_ORIGIN`

範例：

```yaml
firewall:
  rules:
    local:
      ignored-paths:
        - /
        - /csrf
        - /v2/api-docs
        - "/**/*.html"
        - "/**/*.js"
        - "/**/*.css"
        - "/**/*.png"
        - "/**/*.jpg"
        - "/**/*.svg"
        - "/**/*.woff2"
        - /swagger-ui.html
        - "/swagger-ui/**"
        - "/swagger-resources/**"
```

常見用途：

- 靜態檔案
- Swagger 資源
- 健康檢查端點
- 前端入口頁

### 9. `allowed-origins`

服務會用協定、正規化後的主機和實際連接埠，比對 HTTP 或 HTTPS 的 `Origin` 與請求 URL。例如 HTTPS 來源省略連接埠，和明確寫出 443 視為相同。
請求 URL 只使用協定、主機和連接埠，路徑和查詢字串不影響結果。
如果來源和 URL 開頭完全相同，`http://my_service:8080` 這類含底線的服務名稱也會視為同來源。
服務位於反向代理後方時，請傳入由框架的受信任代理設定解析出的公開請求 URL。

跨來源請求會用 `allowed-origins` 比對來源的主機和明確寫出的連接埠。規則不含協定時，HTTP 和 HTTPS 來源都接受。加上 `https://` 則只接受 HTTPS，可避免網路上的攻擊者偽造 HTTP 來源的頁面。

範例：

```yaml
firewall:
  rules:
    local:
      allowed-origins:
        - localhost:8080
        - example.com
        - "*.example.com"
        - "**.apps.example.net:8443"
        - "localhost:*"
        - "https://app.example.org"
        - "https://*.app.example.org"
```

- 主機比對不分大小寫。YAML 中的萬用字元規則請加引號。`*.example.com` 只符合下一層，例如 `qa.example.com`。`**.apps.example.net:8443` 同時符合 `ui.apps.example.net:8443` 和 `dev.ui.apps.example.net:8443`。兩種萬用字元都不包含後綴本身。
- 規則省略連接埠時，只符合同樣省略連接埠的來源。`:8080` 要求明確寫出該連接埠。`:*` 則兩者都接受。這項規則用於同來源檢查之後的跨來源白名單。
- 規則含有協定時，省略連接埠和寫出預設連接埠的意義相同，因此 `https://app.example.org` 和 `https://app.example.org:443` 是同一條規則。
- 要允許主網域和一層子網域的任何連接埠，請同時設定 `example.com:*` 和 `*.example.com:*`。要涵蓋所有層級的子網域，第二條改用 `**.`。
- IP 主機請寫完整位址，例如 `127.0.0.1:*` 或 `[::1]:8080`。網域萬用字元不能比對 IP 範圍，要取代這份清單中的 IP 範圍寫法時，請逐一列出需要的來源主機。用戶端 IP 規則檢查的是另一個值。
- **特別注意：沒有設定 `allowed-origins` 或清單為空時，不檢查來源。** 跨來源請求和格式錯誤的來源會得到和一般請求相同的結果，不會回傳 `CROSS_ORIGIN`。要拒絕所有跨來源請求時，請只列出自己的網站。沒有加上 CORS 標頭時，瀏覽器仍不會讓其他網站讀取回應，但表單送出這類簡單請求會被執行，請另外防範 CSRF。
- 沒有 `Origin` 標頭時，略過跨來源檢查。不透明來源（`Origin: null`）視為跨來源，需要 `'null'` 之類的規則才能通過。
- 不含協定的來源（例如 `ui.example:8443`）視為格式錯誤，即使主機在白名單內也會被拒絕。
- 有 Origin 但請求 URL 缺少或無效時，必須符合跨來源白名單。格式錯誤的來源會被拒絕。

### 10. 具名規則組

`firewall.rules` 是 Map，key 為自訂名稱，value 為規則組。
**所有規則組會同時生效。** `local` 和 `cloud` 只是識別名稱，不會用來選擇環境。只想在某個環境生效的規則組，請放在該環境的 profile 設定檔。

適合使用多個規則組的情況：

- 分開管理共用規則和環境專用規則
- 保持基礎規則單純
- 擴充既有清單而不覆蓋它

同類清單會合併，路徑群組會附加，規則組的順序不影響結果。規則組只能增加規則，因此白名單多一筆就會放寬存取範圍。
如果兩個設定檔在同一名稱下設定同一份清單，Spring Boot 只採用優先順序較高的檔案。要合併兩者，請使用不同名稱。
沒有規則的規則組不會限制任何請求。Spring Boot 4.2.1 接受 `cloud:` 這類空白值，3.0.0、3.5.16 和 4.0.11 則無法綁定而啟動失敗，使用這些版本時請省略該規則組。

範例：

```yaml
firewall:
  rules:
    local:
      allowed-origins:
        - example.com
    cloud:
      allowed-origins:
        - qa.example.com
        - dev.example.com
```

### 11. `path-groups` 與 HTTP 方法

```yaml
firewall:
  rules:
    local:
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

HTTP 方法是 `FirewallRequest` 的第一個欄位。
以上述設定為例，`192.168.1.0/24` 的使用者可以讀取報表。對 `/reports` 發出 POST，則需要用戶端位於 `192.168.2.0/24`，**而且**代理主機位於 `10.1.0.0/16`。

- 每組至少要有一個路徑，符合任一路徑即可。
- 方法名稱區分大小寫。只要符合路徑的群組中有任一組設定了方法，請求就必須至少符合其中一個方法。需要 `HEAD` 和 `OPTIONS` 時請明確列出。請求缺少方法時，無法通過方法限制。
- 省略 `methods` 時，群組適用於所有方法。即使另一個指定方法的群組已符合，這類群組的限制仍然有效。所有適用的群組都必須通過，與順序無關。可互相替代的位址請放在同一份清單。
- 有設定的位址清單都不能為空，而且都必須符合。兩份清單都省略時會拒絕存取。全域 IP 規則和 `protected-paths` 仍然有效。
- 不同名稱的規則組會附加群組。用相同名稱呼叫 `add()` 則會取代該名稱原有的群組。Java 設定請用 `FirewallProperties.PathGroup(paths, methods, allowedClientIps, allowedRemoteIps)`，參數為字串陣列，省略的欄位傳 `null`。

## 規則判斷順序

`FirewallService.parse(...)` 依下列順序判斷，沒有設定規則的步驟會略過：

1. 檢查 `blocked-client-ips` 和 `blocked-remote-ips`
2. 檢查 `allowed-client-ips` 和 `allowed-remote-ips`
3. 有規則用到路徑時，解碼路徑並拒絕有歧義的寫法
4. 檢查路徑是否符合 `protected-paths`
5. 符合時，驗證 `protected-path-client-ips` 和 `protected-path-remote-ips`
6. 檢查符合的 `path-groups` 是否允許該方法和位址
7. 有設定 `allowed-origins` 時，檢查是否為跨來源請求
8. 是跨來源時，驗證 `allowed-origins`
9. 檢查路徑是否符合 `ignored-paths`
10. 回傳 `FirewallResult`

### 全域 IP 規則與路徑群組

遇到第一個拒絕就結束檢查。全域 IP 規則先於共用的受保護路徑和路徑群組。群組可以進一步限制存取，但不能為全域拒絕開例外。所有適用的群組都必須通過，與 YAML 順序無關。每個規則組中的群組都套用相同檢查。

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

沒有 Origin 標頭的 `GET /reports` 請求，結果如下。

| 用戶端 IP | 全域檢查 | 群組檢查 | 結果 |
|---|---|---|---|
| `192.168.1.9` | 已封鎖 | 略過 | `CLIENT_IP_BLOCKED` |
| `203.0.113.7` | 不在白名單 | 略過 | `CLIENT_IP_NOT_ALLOWED` |
| `192.168.2.8` | 通過 | 不在白名單 | `PATH_GROUP_CLIENT_IP_NOT_ALLOWED` |
| `192.168.1.8` | 通過 | 通過 | `PASSED` |

`192.168.1.8` 發出 `POST /reports` 會回傳 `PATH_GROUP_METHOD_NOT_ALLOWED`，因為只列出 `GET`。其他路徑的請求仍要通過全域檢查。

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

## 監控

Firewall 不保留計數，由應用程式記錄每個請求的結果，因此監控數據和回傳結果一致。Firewall JAR 不依賴 Micrometer。使用 Micrometer 時，請將 `examples/FirewallMetrics.java` 複製到應用程式的監控 package，並加上 package 宣告。每個請求的結果記錄一次。

```java
FirewallMetrics metrics = new FirewallMetrics(registry);
metrics.record(firewallService.parse(request));
```

範例以 `firewall.requests` 記錄，標籤為 `allowed`、`reason`、`rule_set`，沒有規則組名稱時填 `none`。規則組名稱請固定，每個名稱都會增加時間序列。以下 Grafana 查詢依原因和規則組顯示每秒拒絕次數。

```promql
sum by (reason, rule_set) (rate(firewall_requests_total{allowed="false"}[$__rate_interval]))
```

## 進階用法

### 執行期新增規則

```java
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Configuration;
import pers.clare.firewall.EnableFirewall;
import pers.clare.firewall.vo.FirewallProperties;
import pers.clare.firewall.service.FirewallService;

@EnableFirewall
@Configuration
public class CustomConfig implements InitializingBean {

    @Autowired
    private FirewallService firewallService;

    @Override
    public void afterPropertiesSet() {
        FirewallProperties properties = new FirewallProperties();
        properties.setIgnoredPaths(new String[]{"/health", "/assets/**"});
        properties.setAllowedOrigins(new String[]{"dev.example.com"});
        firewallService.add("custom", properties);
    }
}
```

如果規則更新時也可能減少，請使用具名規則組。

```java
firewallService.add("cloud", properties);
firewallService.add(Map.of("local", local, "cloud", cloud));
firewallService.remove("cloud");
```

服務依名稱保存每個規則組，初始名稱來自 `firewall.rules`。

- `add()` 會取代同名的規則組、保留其他規則組，再重新合併全部。新規則組中沒有的項目會失效，除非其他規則組仍包含它。
- `remove()` 移除一個規則組後重新合併其餘規則組。名稱不存在時回傳 `false`。
- 請使用固定名稱。每次更新都用新名稱，會不斷增加生效中的規則組。
- 移除白名單的最後一筆會解除該限制。
- 一次 `add(map)` 就是一次更新。任何一筆無效時，所有規則都不變。

已移除的方法：

- `addRules()`：改用 `add()`，每個來源使用不同名稱。重複使用同一名稱會取代原有規則。
- `prepareRules()`、`replaceRules()`、`reset()`：改用 `add()` 和 `remove()`。

要在資料庫交易提交前驗證規則，請呼叫 `new FirewallService().add("database", properties)`，規則無效時會拋出 `IllegalArgumentException`。提交後，再對使用中的服務呼叫 `add("database", properties)`。
每次 `parse()` 都使用開始時生效的規則。

### 建議做法

- 將穩定的基礎規則放在一個具名規則組，例如 `local`
- 將環境擴充規則放在另一個規則組，例如 `cloud`
- 可以的話優先使用固定字串
- 網段用 CIDR，子網域用萬用字元，路徑規則以區段為界
- `protected-paths` 只放真正敏感的端點

## 升級到 3.0

3.0 有多項不相容變更。升級前請依序確認設定名稱、import、Java 呼叫和檢查行為。

### YAML 設定名稱遷移

**不相容變更。** `firewall.rule` 和 `firewall.additional-rule` 已改為 `firewall.rules` 下的具名規則組。例如將 `rule` 移到 `rules.local`，`additional-rule` 移到 `rules.cloud`。名稱可以自訂。
Java 請將 `FirewallConfiguration.getRule()` 和 `getAdditionalRule()` 改為 `getRules()`。

每個規則組都要使用新名稱。清單名稱統一用複數。client IP 指終端使用者，remote IP 指直接連線到服務的對端。**不相容變更**，升級前請遷移所有區塊。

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

Spring Boot 啟動時會拒絕 `firewall` 下的未知名稱，包含舊名稱，以及直接寫在 `rules` 下而沒有規則組名稱的規則。
各群組內的 IP 欄位也要一併更名。`paths` 和 `methods` 維持不變。
用 `properties.setAllowedClientIps(...)` 設定用戶端白名單，群組使用 `FirewallProperties.PathGroup`。

**不相容變更。** `FirewallService` 的規則 getter 和公開的 `FirewallRule` 類別已移除，請用 `parse(FirewallRequest)` 取得判斷結果。
`FirewallProperties` 的 getter 不變。

### Package 遷移

**不相容變更。** 類別已依用途分到不同 package。請更新 import 並重新編譯呼叫端。YAML 設定名稱和方法行為不變。

| 類別 | Package |
|---|---|
| `EnableFirewall` | `pers.clare.firewall` |
| `FirewallConfiguration`、`FirewallAutoConfiguration` | `pers.clare.firewall.config` |
| `FirewallProperties`、`FirewallRequest`、`FirewallReason`、`FirewallResult` | `pers.clare.firewall.vo` |
| `FirewallService` | `pers.clare.firewall.service` |

`rule` package 中的類別僅供函式庫內部使用，日後可能變動。

### Java API 遷移

**不相容變更。** 唯一的進入點是 `parse(FirewallRequest)`。請將所有逐一傳參數的呼叫和舊的巢狀請求類別，改為獨立的 record `pers.clare.firewall.vo.FirewallRequest`，遷移後重新編譯使用端。
原本使用四參數多載的呼叫端，如果有設定直接連線 IP 白名單，現在必須傳入直接連線位址才能通過。

```java
var request = new FirewallRequest(method, path, url, origin, clientIp, remoteIp);
FirewallResult result = service.parse(request);
```

**不相容變更。** 公開的布林檢查方法已移除。要取得判斷結果請用 `parse(FirewallRequest)`。沒有設定白名單或白名單為空時，允許所有位址。

**不相容變更。** 個別檢查方法不能再覆寫。自訂檢查請放在應用程式中，於 `parse()` 之前或之後執行。

| 已移除的名稱 | 目前的 `FirewallReason` |
|---|---|
| `DEFEND_PATH_DENIED`、`ACCESS_DEFEND_DENIED` | `PROTECTED_PATH_*`、`PATH_GROUP_*` |
| `CROSS_ACCESS_DENIED` | `ORIGIN_NOT_ALLOWED`、`ORIGIN_INVALID` |
| `ACCESS_DENIED` | `CLIENT_IP_*`、`REMOTE_IP_*` |
| `ACCESS` | `PASSED` |
| `CROSS_ACCESS` | `CROSS_ORIGIN` |
| `IGNORE_PATH_ACCESS` | `IGNORED_PATH` |
| `IGNORE_PATH_CROSS_ACCESS` | `IGNORED_PATH_CROSS_ORIGIN` |

呼叫 `parse()` 時請傳入完整的 Origin 標頭。

`getStats()` 已移除，由應用程式依每次的 `FirewallResult` 記錄監控。監控範例的標籤已從 `result` 改為 `allowed`、`reason`、`rule_set`，請連同應用程式一起更新圖表與告警。

### 3.0 的檢查變更

**不相容變更。** 升級前請確認以下項目。

- 比對前會將請求路徑的百分號編碼解碼一次。只要有規則用到路徑，缺少路徑、格式錯誤或寫法有歧義的請求就會以 `PATH_INVALID` 拒絕。見「路徑比對規則」。
- `blocked-client-ips` 或 `blocked-remote-ips` 有內容時，每個請求對應的位址都必須是有效 IP，否則結果為 `CLIENT_IP_INVALID` 或 `REMOTE_IP_INVALID`。升級前請確認兩個位址都有傳入。
- 路徑規則必須以 `/` 開頭，並使用解碼後的寫法，否則載入時會報錯。
- 有設定 `allowed-origins` 才檢查來源。沒有設定時，以前會拒絕跨來源請求，現在會放行。如果依賴這項拒絕，請在升級前設定。
- 錯誤訊息會標示規則組和設定名稱，例如 `Invalid rule set cloud, allowed-client-ips: ...`。

## 範例與文件

- IP、網域、HTTP 方法、規則群組與統計（`examples/rules.zh-TW.md`）
- 獨立 Java 範例（`examples/FirewallExample.java`）：只在記憶體中執行，會檢查具名規則更新、輸入無效時的還原和路徑群組。使用 JDK 17 以上和建置好的 JAR 執行：

```shell
java -cp target/firewall-4.0.0-RELEASE.jar examples/FirewallExample.java
```

- Micrometer 監控範例（`examples/FirewallMetrics.java`）
