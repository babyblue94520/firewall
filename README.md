# Firewall

English ｜ [繁體中文](README.zh-TW.md)

**Block an abusive IP without restarting your service.**
Firewall is a request firewall library for Java. It checks each request by IP, path, HTTP method and origin, and tells you the reason. Rules can change while the service is running.

```java
FirewallProperties emergency = new FirewallProperties();
emergency.setBlockedClientIps(new String[]{"203.0.113.0/24"});
firewallService.add("emergency", emergency);
// Requests from 203.0.113.8 now get CLIENT_IP_BLOCKED from rule set emergency
```

## Introduction

### Use cases

#### An abusive network floods your API at night

Requests keep arriving while you edit the configuration, redeploy and wait for a restart. With an update trigger already in place, you send one emergency rule set to block the network or close the affected API. Remove it when the incident is over, and your other rules stay as they were. See "Update rules on a live system".

#### The admin area is for the office network only

Even with a leaked password, requests from outside networks are denied. This configuration requires the user to be on the office network **and** the request to come through a specific gateway. Connecting directly around the gateway is denied too.

```yaml
firewall:
  rules:
    admin:
      protected-paths: ["/admin/**", "/actuator/**"]
      protected-path-client-ips: [10.20.0.0/16]
      protected-path-remote-ips: [10.0.0.10]
```

#### Only your payment partner may send callbacks

A callback URL has to be public, but only the partner needs it. This configuration accepts only POST requests from the partner's network and leaves your other APIs alone.

```yaml
firewall:
  rules:
    partner:
      path-groups:
        - paths: [/api/payment/callback]
          methods: [POST]
          allowed-client-ips: [198.51.100.0/24]
```

#### A customer reports a 403 and nobody knows what blocked it

Every result includes the reason and the responsible rule set. Write them to the log and you know which part of the configuration to check.

```text
Denied: PATH_GROUP_CLIENT_IP_NOT_ALLOWED partner
```

#### Access rules are scattered, and one change means searching several places

IP limits are in Nginx, path checks are in code and cross-origin settings are in yet another file. Keep them together in `application.yml` or Java configuration and check them through one entry point. Named rule sets keep shared and environment-specific rules apart.

#### The blocklist keeps growing

With tens of thousands of entries, comparing them one by one slows down every request. Exact addresses and CIDR prefixes are indexed, so looking up one IP among 100,000 CIDR rules takes about 0.14 µs. See "Performance".

### Is it right for you?

| Good fit | Use another tool |
|---|---|
| Rules depend on your application's paths and HTTP methods | Volumetric DDoS: block it at the CDN or network layer |
| Rules come from your admin console or database and must apply at once | Limiting request rates: use a rate limiter |
| You need the reason for every denial | User identity and permissions: use an authentication and authorization framework |
| You do not want to run another service just for IP rules | Inspecting request content, such as SQL injection: use a WAF |

### How it works

1. Load one or more named rule sets from `application.yml` or Java. All of them are active together.
2. Your filter passes each request to `FirewallService.parse()`.
3. Your code allows or denies the request based on the returned `FirewallResult`.

The library only makes the decision. It does not intercept requests or send HTTP 403 responses.

### Supported rules

| Purpose | Keys |
|---|---|
| Allow only listed IPs | `allowed-client-ips`, `allowed-remote-ips` |
| Block listed IPs | `blocked-client-ips`, `blocked-remote-ips` |
| Limit which IPs can reach sensitive paths | `protected-paths`, `protected-path-client-ips`, `protected-path-remote-ips` |
| Limit IPs per path and HTTP method | `path-groups` |
| Limit cross-origin requests | `allowed-origins` |
| Mark paths for special handling after all checks pass | `ignored-paths` |

The client IP is the end user's address. The remote IP is the address connected directly to your service, such as Nginx or an API gateway.

### Contents

- **About Firewall**: Use cases · Is it right for you? · How it works · Supported rules
- **Get started**: Requirements · Installation · Quick start
- **Operations**: Update rules on a live system · Metrics · Performance
- **Rule reference**: Rule format · Complete example · Rule guide · Evaluation order · Parse result
- **More**: Advanced · Upgrade to 3.0 · Examples and documents

## Update rules on a live system

`FirewallService` can add, replace or remove rule sets while the service is running. Every check that starts afterwards uses the new rules.

```java
// Block an abusive network and close the export API for now
FirewallProperties emergency = new FirewallProperties();
emergency.setBlockedClientIps(new String[]{"203.0.113.0/24"});
emergency.setPathGroups(new FirewallProperties.PathGroup[]{
        new FirewallProperties.PathGroup(new String[]{"/api/export/**"}, null, null, null)
});
firewallService.add("emergency", emergency);

// Remove it when the incident is over. The other rules are unaffected
firewallService.remove("emergency");
```

| Need | What to do |
|---|---|
| Block an abusive IP or network | Set `blockedClientIps` |
| Close an API for a while | Set a `PathGroup` with only paths, which denies every request |
| Keep an API for internal use only | Set a `PathGroup` with the paths and the allowed IPs |
| Change the emergency rules | Call `add()` again with the same name. It replaces the whole set, so pass the full list |
| Lift the emergency rules | Call `remove("emergency")` |

- **Other rules stay as they are**: Emergency rules have their own set. Adding or removing it does not touch the rules loaded from `application.yml`.
- **Mistakes do not take effect**: Invalid rules throw `IllegalArgumentException` and the existing rules keep working.
- **No switch in the middle of a check**: A running check keeps the rules it started with. Later checks use the new ones.

Prepare the following in advance:

- **Connect the filter and a way to trigger updates.** Your application provides the trigger, such as an admin API, database polling or a message. Restrict it to administrators.
- **Store and distribute the rules yourself.** `add()` only updates the memory of the current service instance, and the change is lost on restart. With several instances, update each one.
- **Make sure the client IP is passed in.** Once a client blocklist is active, requests with a missing or unrecognized client IP are also denied.

See "Add rule at runtime" for all update rules.

## Performance

**With 100,000 CIDR rules, looking up one IP takes about 0.14 µs, or about 7.3 million RPS on one thread.** These tests cover Java methods only, without HTTP or a database, and cannot be converted into service throughput.

**RPS** in these tables means completed method calls per second, not HTTP requests per second.

### Speed of each operation

Single thread, average of three runs.

| Operation | Time per call | RPS |
|---|---:|---:|
| Check global IP rules | about 0.09 µs | about 10.7 million |
| Check path groups and origin | about 0.37 µs | about 2.7 million |
| Replace a rule set containing one IP at runtime | about 0.48 µs | about 2.1 million |

With 8 threads checking path groups and origin, the total is about 16.3 million RPS. Updates take longer as the number of rules grows.

### Lookup time with 100,000 CIDR rules

Same IPv4 /26 rules, single thread. **Lower times and higher RPS are better.**

| Implementation | Time as provided | RPS as provided | Time with added index | RPS with added index | Original lookup method |
|---|---:|---:|---:|---:|---|
| **Firewall** | **0.14 µs** | **about 7.3 million** | not needed | not needed | Built-in prefix tree |
| Jetty Util 12.0.35 | 1,230 µs | 816 | 0.39 µs | about 2.58 million | One by one |
| Spring Security 6.5.10 | 7,400 µs | 135 | 1.9 µs | about 540,000 | One by one |
| Guardian Core 1.11.0 | 21,000 µs | 48 | 6.0 µs | about 170,000 | One by one |
| jCasbin 1.99.0 | 58,000 µs | 17 | 16 µs | about 60,000 | One policy expression per rule |

The gap comes mainly from having an index or not. It does not rank the frameworks as a whole. The added index is part of the test code, fits only this data set and was measured in one run, so read it as an order of magnitude.

### Compared with another prefix tree

`IPv4AddressTrie` from IPAddress 5.5.1, also with 100,000 IPv4 /26 rules.

| Item | Firewall | IPv4AddressTrie | Difference |
|---|---:|---:|---|
| Look up one IP string | 0.10 µs | 0.41 µs | about 4.2× |
| Lookup RPS | about 10.26 million | about 2.46 million | about 4.2× |
| Build the index | 19 ms | 107 ms | about 5.5× |
| Memory held by the index | 4.9 MiB | 110.7 MiB | about 23× |

`IPv4AddressTrie` does more, because it keeps address objects that can be retrieved. Building it from numeric values reduces its memory to 50.3 MiB.

### Reading these numbers

- Measured on 2026-12-26 and 27 with an i9-13900HX, JDK 21 and JMH 1.37. Each table is a separate run, so do not compare across tables.
- The numbers come from builds made during 3.0 development. Path decoding and IP validity checks added later increase the cost of a check and have not been measured again.
- Test conditions, individual runs and commands (繁體中文): direct Java benchmarks (`benchmark/direct.zh-TW.md`) · prefix tree comparison (`benchmark/trie.zh-TW.md`)

## Requirements

### Java and Spring compatibility

| Firewall version | Minimum Java | Spring Boot (optional) | Spring Framework | Spring Boot build version |
|---|---|---|---|---|
| 4.0.0-RELEASE | 17 | 3.x, 4.x | 6.x, 7.x | 4.2.1 |
| 3.0.0-RELEASE | 17 | 3.x, 4.x | 6.x, 7.x | 3.5.16 |

4.0.0 is built with Spring Boot 4. Its API and configuration are unchanged from 3.0.0.

Only 3.0.0 and later are maintained. The test suite was run on Java 17 with Spring Boot 3.0.0, 3.5.16, 4.0.11 and 4.2.1.
The only difference was on 4.2.1, where blank rule sets are accepted. See "Named rule sets".

- **Without Spring**: Create a `FirewallService` and pass a name and a `FirewallProperties` instance to
  `add("local", properties)`. The core API needs only Java 17 and has no runtime dependencies.
- **With Spring Boot**: `@EnableFirewall` and rules in `application.yml` need a Spring Boot starter in your application.
  Firewall does not bring in Spring Boot, so your application chooses the version.

### Limits

- **Java 8 and 11 cannot load the library.** It is compiled for Java 17.
- **You supply the filter.** The library does not depend on the Servlet API and only takes strings such as the method, path and IP.
  The filter example uses `jakarta.servlet`. In other web frameworks, pass the same values from your own interceptor.
- **Rules live in the memory of one instance.** Changes made at runtime are lost on restart and are not sent to other instances.
- **The reverse proxy example is for embedded Tomcat.** Other servers need their own way to save the direct peer address.

## Installation

```xml
<dependency>
    <groupId>io.github.babyblue94520</groupId>
    <artifactId>firewall</artifactId>
    <version>4.0.0-RELEASE</version>
</dependency>
```

Version 4.0.0-RELEASE is available from Maven Central.

## Quick Start

### 1. Add rules in `application.yml`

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

### 2. Enable firewall configuration

```java
import pers.clare.firewall.EnableFirewall;

@EnableFirewall
public class Application {
}
```

### 3. Parse request in your filter

Use the same path format for rules and requests. The examples use paths relative
to the application context, so `/app/admin` under context `/app` is checked as
`/admin`. If your router rewrites paths, pass the rewritten path in its encoded form.

`clientIp` must be a single address. Take it from `X-Forwarded-For` only through your framework's trusted proxy
configuration. Otherwise callers can choose their own address and pass an allowlist or avoid a blocklist. The raw
header value, such as `8.8.8.8, 10.0.0.1`, is denied by any client allowlist or blocklist.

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
        String remoteIp = request.getRemoteAddr(); // behind a proxy, use peerAddress from step 4

        var firewallRequest = new FirewallRequest(request.getMethod(), path, url, origin, clientIp, remoteIp);
        if (!firewallService.parse(firewallRequest).allowed()) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return;
        }

        chain.doFilter(req, res);
    }
}
```

### 4. Behind a reverse proxy

> **`getRemoteAddr()` is not always the direct peer.** With forwarded header handling enabled, it returns the client IP instead
> of the proxy's address. Rules such as `allowed-remote-ips` and `protected-path-remote-ips` then deny requests that came
> through your proxy. Spring Boot turns this on by itself on cloud platforms such as Kubernetes, so an application can
> behave differently after deployment.

Save the direct peer address in a Tomcat valve, and always read `remoteIp` from the saved value. It stays correct
whichever `server.forward-headers-strategy` is in use. The following is for Spring Boot 4 with embedded Tomcat.
On Spring Boot 3, import `org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory` instead.

Use `getPeerAddr()`, not `getRemoteAddr()`. Spring Boot 4.2 processes forwarded headers before your valve runs, so
`getRemoteAddr()` is already the client IP there. Register the class as a bean:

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

Let Tomcat resolve the client IP, and list only your own proxies:

```yaml
server:
  forward-headers-strategy: native
  tomcat:
    remoteip:
      internal-proxies: 10\.0\.0\.10  # regular expression, trusted proxies only
```

In the filter, use both values:

```java
String clientIp = request.getRemoteAddr();                          // resolved by Tomcat
String remoteIp = (String) request.getAttribute("peerAddress");     // direct peer
```

- Set `internal-proxies` explicitly. The default trusts every private address, so any internal machine could supply its own `X-Forwarded-For`.
- Avoid `forward-headers-strategy: framework` for IP rules. It takes the first address in the header without checking who sent it,
  so a caller can choose its own client IP unless the proxy overwrites the header.
- With `forward-headers-strategy: none`, `peerAddress` still works, but `getRemoteAddr()` is the proxy. Resolve `clientIp` yourself.
- If the bean is missing, `peerAddress` is `null` and any configured remote IP allowlist denies the request.
- `peerAddress` is the last network hop. NAT, a Kubernetes Service or a layer 4 load balancer can replace the proxy's address before
  the connection arrives. Log the value in production before you write the allowlist.
- The bean only applies to embedded Tomcat. On an external Tomcat, configure the valve in `server.xml` before `RemoteIpValve`.
  On other servers, save the address before forwarded headers are applied.

## Rule Format

> **Warning: an empty allowlist allows every address.** `allowed-client-ips: []` and `allowed-remote-ips: []` mean the
> same as leaving the list out. An empty `protected-path-remote-ips` skips the remote IP check. No error is raised, so check
> for zero rows before calling `add()` with rules from a database. Entries for the same list in another rule set still apply.
> An empty `protected-path-client-ips` denies every client, and an empty address list in `path-groups` is rejected.

| List | Accepted syntax |
|---|---|
| Client and remote IPs | IPv4 and IPv6 literals or CIDR prefixes |
| Cross-origin domains | Exact hosts, `*.` or `**.` suffix patterns, optional `http://` or `https://`, optional port or `:*` |
| Paths | Exact paths, whole-segment stars, subtrees and extensions (see "Path matching rules") |
| HTTP methods | Exact, case-sensitive tokens |

**Breaking configuration change.** Remove all `regex:` rules before upgrading.
Every list that still uses it is rejected.

### Exact addresses

```yaml
firewall:
  rules:
    local:
      allowed-client-ips:
        - 127.0.0.1
        - 172.16.0.23
```

### Path matching rules

The same grammar applies to `protected-paths`, `ignored-paths`, and each
`path-groups[].paths` list.
An entry must match the whole path. Matching is case-sensitive.

| Rule | Meaning | Matches | Does not match |
|---|---|---|---|
| `/admin` | Exact string | `/admin` | `/admin/`, `/admin/users` |
| `/admin/*` | One nonempty segment | `/admin/users` | `/admin/`, `/admin/users/1` |
| `/api/*/orders/*` | One segment per star | `/api/v1/orders/42` | `/api//orders/42` |
| `/admin/**` | Base and all descendants | `/admin`, `/admin/`, `/admin/users/1` | `/administrator`, `/x/admin` |
| `/files/*/**` | One segment, then zero or more | `/files/a`, `/files/a/b` | `/files`, `/files/` |
| `/**` | Any absolute path | `/`, `/a/b` | empty or relative paths |
| `/**/*.js` | Final extension at any depth | `/app.js`, `/a/app.min.js`, `/.js` | `/app.JS`, `/app.js.map` |

- Every rule requires a leading slash and cannot have surrounding whitespace.
  Rules cannot contain repeated slashes, `;`, `\`, `%`, control characters or
  `.` and `..` segments. Write `/a b` instead of `/a%20b`. A single `*` must occupy a complete
  segment. It never consumes a slash. A trailing slash is significant for
  exact and single-segment rules.
- `**` must be the final segment except for the special form `/**/*.ext`.
  This form takes one nonempty extension without dots, slashes or stars.
  Patterns such as `/a/**/b`, `/swagger-*`, `/*.js` and `/**/*.tar.gz` are invalid.
  Rules containing `?` or `#` are rejected.
- Pass the encoded request path without the context path, query string or fragment,
  such as the value from `getRequestURI()`. The library decodes percent escapes once,
  so `/%61dmin` matches the rule `/admin`. Do not decode the path yourself.
- If any rule set has `protected-paths`, `path-groups` or `ignored-paths`, a path that servers can interpret in
  different ways is denied with `PATH_INVALID`. This covers `;`, `\`, `//`, `.` and `..` segments,
  control characters, `%2F`, `%25` and malformed escapes or UTF-8. URLs with `;jsessionid=` are therefore denied.
  A null or empty path, a path without a leading slash (including `*`), and a path with `?` or `#` are also denied.
- An extension rule such as `/**/*.js` also matches `/users/bob.js`, which a route such as `/users/{id}` can handle.
  If your filter skips the login for `IGNORED_PATH`, ignore static directories such as `/assets/**` instead.
- Exact strings use a set. Compressed radix trees index wildcard paths and
  extensions. Within a list, any match succeeds. Across applicable path
  groups, every group must pass. Rule order gives no override priority.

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

**Migration from regex.** Replace `regex:^/admin(/.*)?$` with `/admin/**`.
Use one extension rule per suffix or list exact files. Enumerate Swagger
routes such as `/swagger-ui.html` and `/swagger-ui/**` explicitly.
`/reports/*` accepts both `/reports/123` and `/reports/latest`. If the old
rule required digits, enforce that constraint in the router or application
before relying on the match. Review old substring searches individually.
There is no automatic conversion.

### CIDR in IP lists

```yaml
firewall:
  rules:
    local:
      allowed-client-ips: [192.168.1.0/24, '2001:db8::/48', 203.0.113.7]
      blocked-client-ips: [192.168.1.128/25]
```

Write a network as `192.168.1.0/24`. The `cidr:` prefix has been removed and is rejected at startup. All client and
remote IP lists accept CIDR, including runtime updates with `service.add(name, properties)`. Fixed addresses and CIDR
can share one list. Prefixes use only the network bits, so `192.168.1.7/24`
matches the same network as `192.168.1.0/24`. Invalid prefixes reject the
entire update. Write rules as numeric addresses without ports, brackets or zone IDs.
Allowlists compare addresses strictly. An address with a port, brackets, a zone ID or
surrounding whitespace never matches, and IPv4-mapped IPv6 literals stay in the IPv6 family.
Blocklists remove those decorations first, and also check an IPv4-mapped IPv6 address
such as `::ffff:192.0.2.1` against the IPv4 rules. If a blocklist is configured, a missing address or a value that still
isn't an IP address is denied with `CLIENT_IP_INVALID` or `REMOTE_IP_INVALID`, because it could be a blocked one.
Exact addresses, including `/32` and `/128`, use a set. Shorter prefixes use
separate IPv4 and IPv6 binary tries. Equivalent IPv6 spellings match.

## Complete Rule Example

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

## Rule Guide

### 1. `allowed-client-ips`

Defines which **client IP** can access the system.

- If this rule is empty, all client IPs are allowed by default.
- If this rule is configured, unmatched client IPs return `CLIENT_IP_NOT_ALLOWED`.
- A configured IP allowlist requires a nonblank address. This also applies to
  remote IPs and protected path allowlists.

Example:

```yaml
firewall:
  rules:
    local:
      allowed-client-ips:
        - 127.0.0.1
        - 192.168.0.0/24
```

### 2. `allowed-remote-ips`

Defines which **remote IP** can access when your service is behind reverse proxy, gateway, or load balancer.

- `clientIp` usually means forwarded real user IP.
- `remoteIp` usually means the direct connection source, such as Nginx, API Gateway, or ingress.
- `parse(FirewallRequest)` applies both rule groups even when the two addresses are identical. A missing remote address cannot satisfy a configured remote allow rule.

Example:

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

Explicit deny list for **client IP**.

- Checked before `allowed-client-ips`
- If matched, result is directly `CLIENT_IP_BLOCKED`

Example:

```yaml
firewall:
  rules:
    local:
      blocked-client-ips:
        - 127.0.0.2
        - 203.0.113.0/24
```

### 4. `blocked-remote-ips`

Explicit deny list for **remote IP**.

- Checked before `allowed-remote-ips`
- If matched, result is directly `REMOTE_IP_BLOCKED`

Example:

```yaml
firewall:
  rules:
    local:
      blocked-remote-ips:
        - 10.0.0.66
        - 172.16.99.0/24
```

### 5. `protected-paths`

Defines protected paths.  
These paths are not fully public even if the request passed normal allow rules.

Example:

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

Typical use cases:

- Actuator management endpoints
- Swagger UI / API docs
- Internal admin tools

### 6. `protected-path-client-ips`

Every request to a path in `protected-paths` must match
`protected-path-client-ips`. An absent or empty client list denies access
even if the remote address is allowed. To check only the remote address,
use a `path-groups` entry with just `paths` and `allowed-remote-ips`.

Example:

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

Defines which **remote IP** may forward requests to `protected-paths`.
When configured, the remote IP must match in addition to the client IP.

This is useful when:

- only specific gateway nodes can access admin endpoints
- internal tools must come through trusted proxy machines

Example:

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

Marks paths for special handling by your filter after all firewall checks pass.

- Normal same-origin request result: `IGNORED_PATH`
- Cross-origin request result: `IGNORED_PATH_CROSS_ORIGIN`

Example:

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

Typical use cases:

- Static files
- Swagger resources
- health check endpoints
- frontend entry page

### 9. `allowed-origins`

The service compares the HTTP or HTTPS `Origin` with the request URL using the
scheme, normalized host and effective port. For example, HTTPS origins with
an omitted port and an explicit port of 443 are equivalent.
Only the scheme and authority of the request URL are used. Its path and query do not affect the result.
When the origin and the start of the URL are identical, service names containing
underscores, such as `http://my_service:8080`, are also accepted as the same origin.
Behind a reverse proxy, pass the public request URL resolved by your framework's
trusted proxy configuration.

For cross-origin requests, `allowed-origins` matches the origin's host and any explicitly supplied port.
A rule without a scheme accepts both HTTP and HTTPS origins. Add `https://` to accept only HTTPS,
because an attacker on the network can forge pages from an HTTP origin.

Example:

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

- Host matching is case-insensitive. Quote wildcard patterns in YAML.
  `*.example.com` matches `qa.example.com` only one label deep.
  `**.apps.example.net:8443` matches both `ui.apps.example.net:8443` and
  `dev.ui.apps.example.net:8443`. Neither wildcard includes the suffix itself.
- An omitted port matches only an omitted port. `:8080` requires that explicit
  port. `:*` accepts both omitted and explicit ports. This applies to the
  cross-origin allowlist after the same-origin check.
- With a scheme, an omitted port and the default port are equivalent, so `https://app.example.org`
  and `https://app.example.org:443` are the same rule.
- Use `example.com:*` plus `*.example.com:*` for the base host and one level of
  subdomains on any port. For a base host and all descendants, use `**.`
  instead of `*.` for the second rule.
- Use exact IP hosts such as `127.0.0.1:*` or `[::1]:8080`. DNS wildcards do
  not match IP ranges. List the required origin hosts explicitly when replacing
  an IP-range expression in this list. Client IP filters check a different value.
- **Warning: without `allowed-origins`, or with an empty list, origins are not checked.** Cross-origin requests and
  malformed origins then return the same result as other requests, never `CROSS_ORIGIN`. To deny all cross-origin
  requests, list only your own site. Browsers still hide the response from other sites unless you add CORS headers,
  but simple requests such as form posts are processed, so protect them against CSRF.
- A missing `Origin` header skips the cross-origin check. An opaque origin
  (`Origin: null`) is cross-origin and needs a matching rule such as `'null'`.
- An origin without a scheme, such as `ui.example:8443`, is malformed and rejected even if the host is listed.
- When an Origin is present and the request URL is missing or invalid, the
  service requires a cross-origin allowlist match. Malformed origins are rejected.

### 10. Named rule sets

`firewall.rules` is a map from a name of your choice to a rule set.
**All rule sets are active together.** The names `local` and `cloud` are only labels
and do not select an environment. To limit a set to one environment, put it in that
profile's configuration file.

Use several sets when you want to:

- separate common rules and environment-specific rules
- keep base rules clean
- extend existing rule lists without replacing them

Lists of the same kind are combined, path groups are appended, and the order of the
sets does not matter. A set can only add rules, so an extra allowlist entry widens access.
If two configuration files define the same list under the same name, Spring Boot uses
only the list from the file with higher precedence. Use different names to combine them.
A set without rules restricts nothing. Spring Boot 4.2.1 accepts a blank value such as `cloud:`, while 3.0.0, 3.5.16 and 4.0.11
fail to bind it at startup. Omit the set on those versions.

Example:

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

### 11. `path-groups` and HTTP methods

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

Pass the HTTP method as the first field of `FirewallRequest`.
For example, a reader in `192.168.1.0/24` can read reports. Posting to
`/reports` requires a writer in `192.168.2.0/24` **and** a proxy in `10.1.0.0/16`.

- Each group requires at least one path. Any listed path can match.
- Method names are case-sensitive. If any matching path group specifies methods,
  the request must match at least one listed method. Include `HEAD` and `OPTIONS`
  explicitly when needed. A missing method cannot satisfy a method restriction.
- Omit `methods` to apply a group to every method. These groups add constraints
  even when a method-specific group matches. All applicable groups must pass,
  regardless of order. Put alternative addresses in the same list.
- Each configured address list must be nonempty and match. Omitting both lists denies access.
  Global IP rules and `protected-paths` still apply.
- Rule sets with different names append groups. `add()` with the same name replaces its groups. For Java configuration, use
  `FirewallProperties.PathGroup(paths, methods, allowedClientIps, allowedRemoteIps)`
  with string arrays and `null` for omitted fields.

## Rule Evaluation Order

`FirewallService.parse(...)` follows this logic. Steps without configured rules are skipped:

1. Check `blocked-client-ips` / `blocked-remote-ips`
2. Check `allowed-client-ips` / `allowed-remote-ips`
3. If any rule uses paths, decode the path and deny ambiguous ones
4. Check whether path matches `protected-paths`
5. If yes, validate `protected-path-client-ips` / `protected-path-remote-ips`
6. Check matching `path-groups` for method and address permissions
7. If `allowed-origins` has entries, check whether the request is cross-origin
8. If cross-origin, validate `allowed-origins`
9. Check whether path matches `ignored-paths`
10. Return a `FirewallResult`

### Global IP rules and path groups

The first denial ends the check. Global IP rules run before shared protected
paths and path groups. A group can further restrict access. It cannot grant
an exception to a global denial. Every applicable group must pass, regardless
of YAML order. The same checks apply to groups in every rule set.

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

For `GET /reports` without an Origin header, the results are as follows.

| Client IP | Global check | Group check | Result |
|---|---|---|---|
| `192.168.1.9` | Blocked | Skipped | `CLIENT_IP_BLOCKED` |
| `203.0.113.7` | Outside allowlist | Skipped | `CLIENT_IP_NOT_ALLOWED` |
| `192.168.2.8` | Passed | Outside allowlist | `PATH_GROUP_CLIENT_IP_NOT_ALLOWED` |
| `192.168.1.8` | Passed | Passed | `PASSED` |

`POST /reports` from `192.168.1.8` returns `PATH_GROUP_METHOD_NOT_ALLOWED` because only
`GET` is listed. Requests to unrelated paths still pass through global checks.

## Parse Result

**Breaking change.** `parse()` returns a `FirewallResult` instead of an `int`. `FirewallType` was removed.

```java
FirewallResult result = service.parse(request);
if (!result.allowed()) {
    log.warn("Denied: {} {}", result.reason(), result.ruleSetName());
    // Denied: CLIENT_IP_BLOCKED cloud
}
```

- `allowed()`: whether the request may continue
- `reason()`: why, as a `FirewallReason`
- `ruleSetName()`: the responsible rule set, such as `local` or `cloud`. `null` when no single set is responsible

| `reason()` | Meaning | `ruleSetName()` |
|---|---|---|
| `PASSED` | Every check passed | `null` |
| `CROSS_ORIGIN` | Allowed cross-origin request | Set that allows the origin |
| `IGNORED_PATH` | Allowed request to an ignored path | Set that declares the path |
| `IGNORED_PATH_CROSS_ORIGIN` | Allowed cross-origin request to an ignored path | Set that declares the path |
| `CLIENT_IP_INVALID`, `REMOTE_IP_INVALID` | Missing or unrecognized IP while a blocklist is configured | `null` |
| `CLIENT_IP_BLOCKED`, `REMOTE_IP_BLOCKED` | IP on a blocklist | Set with the blocked address |
| `CLIENT_IP_NOT_ALLOWED`, `REMOTE_IP_NOT_ALLOWED` | IP outside the global allowlist | The only set with this allowlist, otherwise `null` |
| `PATH_INVALID` | Missing or malformed path, or one with more than one possible meaning | `null` |
| `PROTECTED_PATH_CLIENT_IP_NOT_ALLOWED`, `PROTECTED_PATH_REMOTE_IP_NOT_ALLOWED` | IP not allowed on a protected path | Set that declares the path |
| `PATH_GROUP_METHOD_NOT_ALLOWED` | Missing or unlisted method | Set of the matching groups, or `null` if they come from several sets |
| `PATH_GROUP_CLIENT_IP_NOT_ALLOWED`, `PATH_GROUP_REMOTE_IP_NOT_ALLOWED` | IP not allowed by a path group | Set of the first denying group |
| `ORIGIN_NOT_ALLOWED` | Origin not listed | `null` |
| `ORIGIN_INVALID` | Malformed Origin header | `null` |

If several sets contain a matching rule, the first one is named. Replacing a set keeps its position.

## Metrics

Firewall keeps no counters. The application records the result of each request, so metrics always agree with the
returned decision. The Firewall JAR has no Micrometer dependency. For Micrometer, copy `examples/FirewallMetrics.java` into the
application's metrics package and add the package declaration. Record each result once.

```java
FirewallMetrics metrics = new FirewallMetrics(registry);
metrics.record(firewallService.parse(request));
```

The example records `firewall.requests` with the tags `allowed`, `reason` and `rule_set`. A missing set name becomes
`none`. Use fixed rule set names, because each name adds time series. Use this Grafana query for denials per second by reason and rule set.

```promql
sum by (reason, rule_set) (rate(firewall_requests_total{allowed="false"}[$__rate_interval]))
```

## Advanced

### Add rule at runtime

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

To update rules that can also shrink, use named rule sets.

```java
firewallService.add("cloud", properties);
firewallService.add(Map.of("local", local, "cloud", cloud));
firewallService.remove("cloud");
```

The service keeps each set by name, starting with the names in `firewall.rules`.
`add()` replaces a set with the same name, keeps the others, and merges all sets again.
Entries missing from the new set stop applying unless another set still contains them.
`remove()` drops one set, merges the rest again, and returns `false` for an unknown name.
Use fixed names. A new name on every update adds another active set each time.
Removing the last entry of an allowlist lifts that restriction. One `add(map)` call is a single update.
If any entry is invalid, nothing changes.

`addRules()` has been removed. Use `add()` with a different name for each source.
Reusing a name replaces its rules.
`prepareRules()`, `replaceRules()` and `reset()` have also been removed. Use `add()` and `remove()`.
To validate rules before a database transaction commits, call
`new FirewallService().add("database", properties)`. It throws `IllegalArgumentException` for invalid rules.
After the commit, call `add("database", properties)` on the active service.
Each `parse()` uses the rules in effect when it starts.

### Suggested usage strategy

- Put stable base rules in one named set, such as `local`
- Put environment extension rules in another set, such as `cloud`
- Use fixed string first when possible
- Use CIDR for networks, wildcard labels for subdomains and segment boundaries for path rules
- Keep `protected-paths` focused on truly sensitive endpoints

## Upgrade to 3.0

Version 3.0 has several breaking changes. Before upgrading, check the configuration keys, imports, Java calls and changed checks in that order.

### YAML key migration

**Breaking change.** `firewall.rule` and `firewall.additional-rule` are replaced by
named rule sets under `firewall.rules`. For example, move `rule` to `rules.local`
and `additional-rule` to `rules.cloud`. The names are free to choose.
In Java, replace `FirewallConfiguration.getRule()` and `getAdditionalRule()` with `getRules()`.

Use the new keys in every rule set.
Each list uses a plural noun. Client IPs identify end users and remote IPs
identify direct connection peers. **Breaking change** — migrate every block before upgrading.

| Removed key | New key |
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

Spring Boot rejects unknown keys under `firewall` at startup, including old names
and rules placed directly under `rules` without a set name.
Rename the nested IP keys in every group as well. Keep `paths` and `methods`.
Use `properties.setAllowedClientIps(...)` to configure the client allowlist and
`FirewallProperties.PathGroup` for groups.

**Breaking change.** The rule getters on `FirewallService` and the public `FirewallRule` class have been removed.
Use `parse(FirewallRequest)` for decisions. The getters on `FirewallProperties` are unchanged.

### Package migration

**Breaking change.** Classes moved into packages by role. Update the imports and recompile
callers. YAML keys and method behavior are unchanged.

| Class | Package |
|---|---|
| `EnableFirewall` | `pers.clare.firewall` |
| `FirewallConfiguration`, `FirewallAutoConfiguration` | `pers.clare.firewall.config` |
| `FirewallProperties`, `FirewallRequest`, `FirewallReason`, `FirewallResult` | `pers.clare.firewall.vo` |
| `FirewallService` | `pers.clare.firewall.service` |

Types in the `rule` package are internal and may change.

### Java API migration

**Breaking change.** The only entry point is `parse(FirewallRequest)`. Replace
all positional calls and the nested request type with the standalone record
`pers.clare.firewall.vo.FirewallRequest`. Recompile consumers after migrating.
Callers of the old four-argument overload must now supply the direct peer
address to satisfy a configured remote allowlist.

```java
var request = new FirewallRequest(method, path, url, origin, clientIp, remoteIp);
FirewallResult result = service.parse(request);
```

**Breaking change.** The public boolean checks have been removed. Use
`parse(FirewallRequest)` for a decision. An omitted or empty allowlist allows every address.

**Breaking change.** The individual checks can no longer be overridden. Put custom checks in the application,
before or after `parse()`.

| Removed name | Current `FirewallReason` |
|---|---|
| `DEFEND_PATH_DENIED`, `ACCESS_DEFEND_DENIED` | `PROTECTED_PATH_*`, `PATH_GROUP_*` |
| `CROSS_ACCESS_DENIED` | `ORIGIN_NOT_ALLOWED`, `ORIGIN_INVALID` |
| `ACCESS_DENIED` | `CLIENT_IP_*`, `REMOTE_IP_*` |
| `ACCESS` | `PASSED` |
| `CROSS_ACCESS` | `CROSS_ORIGIN` |
| `IGNORE_PATH_ACCESS` | `IGNORED_PATH` |
| `IGNORE_PATH_CROSS_ACCESS` | `IGNORED_PATH_CROSS_ORIGIN` |

Pass the complete Origin header to `parse()`.

`getStats()` has been removed. The application records metrics from each `FirewallResult`.
The metrics example now uses the tags `allowed`, `reason` and `rule_set` instead of `result`.
Update dashboards and alerts together with the application.

### Changed checks in 3.0

**Breaking change.** Review these points before upgrading.

- Request paths are percent-decoded once before matching. If any rule uses paths, a request path with more than one
  possible meaning, or a missing or malformed one, is denied with `PATH_INVALID`. See "Path matching rules".
- If `blocked-client-ips` or `blocked-remote-ips` has entries, the matching address of every request must be a valid IP.
  Otherwise the result is `CLIENT_IP_INVALID` or `REMOTE_IP_INVALID`. Pass both addresses before upgrading.
- Path rules must start with `/` and be written in decoded form. Other values fail when the rules are loaded.
- Origins are checked only if `allowed-origins` has entries. Without it, cross-origin requests were denied before
  and now pass. Set it before upgrading if you rely on that denial.
- Error messages name the rule set and the key, such as `Invalid rule set cloud, allowed-client-ips: ...`.

## Examples and documents

- IPs, domains, HTTP methods, path groups and metrics, in Chinese (`examples/rules.zh-TW.md`)
- Standalone Java example (`examples/FirewallExample.java`): checks named updates, rollback on invalid input and path groups in memory. Run it with JDK 17+ and the built JAR:

```shell
java -cp target/firewall-4.0.0-RELEASE.jar examples/FirewallExample.java
```

- Micrometer metrics example (`examples/FirewallMetrics.java`)
