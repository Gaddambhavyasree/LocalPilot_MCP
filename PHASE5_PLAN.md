# LocalPilot MCP — Phase 5: Browser & Network Integrations

LocalPilot extends to browser automation and network API tools, building on the secure foundation of Phases 1–4. All 36 Phase 1–4 tools remain functional. New browser and network tools add local-only, configuration-gated capabilities with strict SSRF prevention, scheme blocking, and credential redaction.

## Tools Implemented (Phase 5)

| # | Tool | Description |
|---|------|-------------|
| 1 | `browser_open_page` | Navigate to a URL in isolated Chromium session |
| 2 | `browser_get_page_info` | Extract page metadata, title, and resources |
| 3 | `browser_get_text` | Extract visible text content from page |
| 4 | `browser_take_screenshot` | Capture page screenshot as base64 |
| 5 | `browser_click` | Click on an element by selector |
| 6 | `browser_fill` | Fill a form field by selector |
| 7 | `browser_press_key` | Press a key in the focused element |
| 8 | `browser_close` | Close the browser session |
| 9 | `check_url_status` | Check HTTP status of a URL with safety checks |
| 10 | `get_local_api_status` | Check local service API health from configured domains |

## Browser Security
- **Scheme blocking**: `file://`, `javascript:`, `data:`, `about:`, `view-source:` rejected
- **Private network blocking**: localhost/127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 blocked by default
- **Config-allowed local**: Only explicitly configured localhost targets permitted
- **No credential access**: Passwords, cookies, tokens, localStorage never exposed
- **No CAPTCHA bypass**, no authentication bypass, no paywall circumvention
- **No automatic file download/execution**
- **Navigation timeouts** and **resource limits** enforced
- **Isolated sessions** per tool call

## Network/API Security
- **Scheme allowlist**: Only `http:` and `https:` permitted
- **Domain restriction**: Requests only to configured domains + approved localhost services
- **SSRF prevention**: No IP-based targeting, no DNS rebinding, no redirect to blocked destinations
- **No port scanning**, network enumeration, or arbitrary host probing
- **Header/credential redaction**: No Authorization, cookies, API keys in output
- **Response size limits** and **request duration limits**
- **Structured JSON** with status, timing, safe error details

## Architecture
- Browser service: Playwright-based, optional dependency
- Network service: HTTPX-based, strict validation
- Both reuse existing: config, permissions, validation, logging, error handling
- Browser dependencies optional; network uses stdlib + httpx
- Preserve STDIO transport and existing OpenCode registration

## Files to Create
- `src/localpilot_mcp/browser_service.py` — Playwright browser automation
- `src/localpilot_mcp/network_service.py` — HTTPX network requests
- `src/localpilot_mcp/browser_tools.py` — 8 browser tool registrars
- `src/localpilot_mcp/network_tools.py` — 2 network tool registrars
- `src/localpilot_mcp/tools/browser_common.py` — Shared browser executor
- `src/localpilot_mcp/tools/network_common.py` — Shared network executor

## Files to Modify
- `src/localpilot_mcp/config.py` — Browser + network config sections
- `src/localpilot_mcp/runtime.py` — Browser + network service instances
- `src/localpilot_mcp/tools/__init__.py` — Phase 5 tool names/registrars (46 total)
- `src/localpilot_mcp/models.py` — Phase literal `phase-5-browser-network`
- `src/localpilot_mcp/server.py` — Phase 5 instructions
- `tests/test_browser_tools.py` — New browser test suite
- `tests/test_network_tools.py` — New network test suite
- `tests/test_phase5_integration.py` — E2E integration tests

## Testing
- pytest with mocked Playwright and HTTPX fixtures
- Blocked schemes, private IPs, redirects, SSRF, timeouts, oversized responses
- Browser navigation, interaction, session isolation, unavailable-browser handling
- Sensitive data redaction verification
- Full Phase 1–5 suite run

## Integration
- MCP Inspector verification for all 10 new tools
- Fresh OpenCode session discovery/live calls
- Existing config preserved, OpenCode hash maintained

## Completion report
Tools implemented, security controls, test counts, Inspector results, OpenCode results, remaining issues.

Do not begin Phase 6.