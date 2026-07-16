# Firewall

Spring Boot request firewall helper.  
Use it to classify requests by IP, path, and cross-domain origin before your own filter or interceptor continues processing.

## Overview

This project loads rules from `application.yml` into `FirewallService`, then lets your application decide how to handle the parsed result.

Supported rule groups:

- `allow-ip`: only these client IPs can access
- `allow-remote-ip`: only these remote IPs can access
- `block-ip`: deny these client IPs
- `block-remote-ip`: deny these remote IPs
- `defend-path`: protected paths
- `defend-allow-ip`: client IPs allowed to access protected paths
- `defend-allow-remote-ip`: remote IPs allowed to access protected paths
- `ignore-path`: trusted or static paths
- `allow-cross-domain`: allowed cross-origin domains

## Requirement

- Spring Boot 2.3+
- Java 8+

## Rule Format

Every rule item supports 2 formats:

1. **Fixed string**

```yaml
firewall:
  rule:
    allow-ip:
      - 127.0.0.1
      - 172.16.0.23
```

2. **Regex rule**: prefix with `regex:`

```yaml
firewall:
  rule:
    allow-ip:
      - regex:192\.168(\.\d{1,3}){2}
      - regex:10\.21(\.\d{1,3}){2}
```

## Quick Start

### 1. Add rules in `application.yml`

```yaml
firewall:
  rule:
    allow-ip:
      - 127.0.0.1
      - regex:192\.168(\.\d{1,3}){2}

    ignore-path:
      - /
      - regex:\.(html|js|css|png|jpg|svg|woff2)$
```

### 2. Enable firewall configuration

```java
import pers.clare.firewall.EnableFirewall;

@EnableFirewall
public class Application {
}
```

### 3. Parse request in your filter

```java
import org.springframework.beans.factory.annotation.Autowired;
import pers.clare.firewall.FirewallService;
import pers.clare.firewall.FirewallType;

public class DemoFilter implements Filter {
    @Autowired
    private FirewallService firewallService;

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
        HttpServletRequest request = (HttpServletRequest) req;
        HttpServletResponse response = (HttpServletResponse) res;

        String path = request.getRequestURI();
        String url = request.getRequestURL().toString();
        String origin = request.getHeader("Origin");
        String clientIp = WebUtil.getClientIp(request);
        String remoteIp = request.getRemoteAddr();

        int type = firewallService.parse(path, url, origin, clientIp, remoteIp);

        if (type == FirewallType.DENIED
                || type == FirewallType.DEFEND_PATH_DENIED
                || type == FirewallType.CROSS_ORIGIN_DENIED) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return;
        }

        chain.doFilter(req, res);
    }
}
```

## Complete Rule Example

```yaml
firewall:
  rule:
    allow-ip:
      - 127.0.0.1
      - regex:192\.168(\.\d{1,3}){2}

    allow-remote-ip:
      - 10.0.0.10
      - regex:172\.16\.\d{1,3}\.\d{1,3}

    block-ip:
      - 203.0.113.10
      - regex:^8\.8\.8\.\d+$

    block-remote-ip:
      - 198.51.100.100

    defend-path:
      - /actuator/env
      - /actuator/metrics
      - regex:[-/]swagger[-/]
      - regex:^/admin(/.*)?$

    defend-allow-ip:
      - 127.0.0.1
      - regex:^192\.168\.1\.\d+$

    defend-allow-remote-ip:
      - 10.0.0.10
      - regex:^172\.16\.10\.\d+$

    ignore-path:
      - /
      - /csrf
      - /v2/api-docs
      - regex:\.(html|js|css|ico|png|jpg|svg|woff2|json)$
      - regex:^/actuator(/.*)?$

    allow-cross-domain:
      - localhost:8080
      - dev.example.com
      - regex:^([^.]+\.)?example\.com(:\d+)?$

  additional-rule:
    allow-cross-domain:
      - qa.example.com
    ignore-path:
      - /health
```

## Rule Guide

### 1. `allow-ip`

Defines which **client IP** can access the system.

- If this rule is empty, all client IPs are allowed by default.
- If this rule is configured, unmatched client IPs return `DENIED`.

Example:

```yaml
firewall:
  rule:
    allow-ip:
      - 127.0.0.1
      - regex:^192\.168\.0\.\d+$
```

### 2. `allow-remote-ip`

Defines which **remote IP** can access when your service is behind reverse proxy, gateway, or load balancer.

- `clientIp` usually means forwarded real user IP.
- `remoteIp` usually means the direct connection source, such as Nginx, API Gateway, or ingress.
- If `clientIp` and `remoteIp` are different, both `allow-ip` and `allow-remote-ip` must match.

Example:

```yaml
firewall:
  rule:
    allow-ip:
      - regex:^192\.168\.1\.\d+$
    allow-remote-ip:
      - 10.10.0.5
      - regex:^172\.20\.\d+\.\d+$
```

### 3. `block-ip`

Explicit deny list for **client IP**.

- Checked before `allow-ip`
- If matched, result is directly `DENIED`

Example:

```yaml
firewall:
  rule:
    block-ip:
      - 127.0.0.2
      - regex:^203\.0\.113\.\d+$
```

### 4. `block-remote-ip`

Explicit deny list for **remote IP**.

- Checked before `allow-remote-ip`
- If matched, result is directly `DENIED`

Example:

```yaml
firewall:
  rule:
    block-remote-ip:
      - 10.0.0.66
      - regex:^172\.16\.99\.\d+$
```

### 5. `defend-path`

Defines protected paths.  
These paths are not fully public even if the request passed normal allow rules.

Example:

```yaml
firewall:
  rule:
    defend-path:
      - /actuator/env
      - /actuator/metrics
      - regex:^/swagger.*
      - regex:^/admin(/.*)?$
```

Typical use cases:

- Actuator management endpoints
- Swagger UI / API docs
- Internal admin tools

### 6. `defend-allow-ip`

Defines which **client IP** may access `defend-path`.

- If request path matches `defend-path`
- and client IP does not match `defend-allow-ip`
- result becomes `DEFEND_PATH_DENIED`

Example:

```yaml
firewall:
  rule:
    defend-path:
      - regex:^/admin(/.*)?$
    defend-allow-ip:
      - 127.0.0.1
      - regex:^192\.168\.10\.\d+$
```

### 7. `defend-allow-remote-ip`

Defines which **remote IP** may forward requests to `defend-path`.

This is useful when:

- only specific gateway nodes can access admin endpoints
- internal tools must come through trusted proxy machines

Example:

```yaml
firewall:
  rule:
    defend-path:
      - regex:^/admin(/.*)?$
    defend-allow-ip:
      - regex:^192\.168\.10\.\d+$
    defend-allow-remote-ip:
      - 10.0.0.10
      - regex:^172\.16\.10\.\d+$
```

### 8. `ignore-path`

Marks paths as trusted/static/special access paths.

- Normal same-origin request result: `IGNORED_PATH_ALLOWED`
- Cross-origin request result: `IGNORED_PATH_CROSS_ORIGIN_ALLOWED`

Example:

```yaml
firewall:
  rule:
    ignore-path:
      - /
      - /csrf
      - /v2/api-docs
      - regex:\.(html|js|css|png|jpg|svg|woff2)$
      - regex:^/swagger.*
```

Typical use cases:

- Static files
- Swagger resources
- health check endpoints
- frontend entry page

### 9. `allow-cross-domain`

Defines which cross-origin domains are allowed.

The service compares:

- request `Origin` header
- request `URL` domain

If they are different, the request is treated as cross-origin.

Example:

```yaml
firewall:
  rule:
    allow-cross-domain:
      - localhost:8080
      - dev.example.com
      - regex:^([^.]+\.)?example\.com(:\d+)?$
```

Notes:

- only domain part is compared
- protocol (`http` / `https`) is ignored when matching
- port is kept as part of the domain string

So:

- `http://localhost:8080` matches `localhost:8080`
- `https://qa.example.com` matches `regex:^([^.]+\.)?example\.com(:\d+)?$`

### 10. `additional-rule`

`additional-rule` works the same as `rule`, but is appended after `rule` during startup.

Use it when you want to:

- separate common rules and environment-specific rules
- keep base rules clean
- extend existing regex/fixed match lists without replacing them

Example:

```yaml
firewall:
  rule:
    allow-cross-domain:
      - example.com
  additional-rule:
    allow-cross-domain:
      - qa.example.com
      - dev.example.com
```

## Rule Evaluation Order

`FirewallService.parse(...)` follows this logic:

1. Check `block-ip` / `block-remote-ip`
2. Check `allow-ip` / `allow-remote-ip`
3. Check whether path matches `defend-path`
4. If yes, validate `defend-allow-ip` / `defend-allow-remote-ip`
5. Check whether request is cross-origin
6. If cross-origin, validate `allow-cross-domain`
7. Check whether path matches `ignore-path`
8. Return final `FirewallType`

This means:

- block rules have highest priority
- allow rules decide default admission
- defend rules protect sensitive paths
- cross-domain rules are checked after IP/path rules
- ignore-path affects returned type, not IP allow/deny logic

## Parse Result

`FirewallType` values:

- `DENIED = -1`: request denied by allow/block rules
- `DEFEND_PATH_DENIED = -3`: request denied because protected path access is not allowed
- `CROSS_ORIGIN_DENIED = -2`: cross-origin request is not allowed
- `ALLOWED = 0`: normal allowed request
- `CROSS_ORIGIN_ALLOWED = 1`: allowed cross-origin request
- `IGNORED_PATH_ALLOWED = 2`: allowed request to ignore path
- `IGNORED_PATH_CROSS_ORIGIN_ALLOWED = 3`: allowed cross-origin request to ignore path

## Advanced

### Add rule at runtime

```java
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Configuration;
import pers.clare.firewall.EnableFirewall;
import pers.clare.firewall.FirewallService;

@EnableFirewall
@Configuration
public class CustomConfig implements InitializingBean {

    @Autowired
    private FirewallService firewallService;

    @Override
    public void afterPropertiesSet() {
        firewallService.getIgnorePath().add("/health");
        firewallService.getIgnorePath().add("regex:^/assets/.*");
        firewallService.getAllowCrossDomain().add("dev.example.com");
    }
}
```

### Suggested usage strategy

- Put stable base rules in `rule`
- Put environment extension rules in `additional-rule`
- Use fixed string first when possible
- Use `regex:` only for ranges or pattern matching
- Keep `defend-path` focused on truly sensitive endpoints

