# Session Binding Middleware

Node.js middleware for IP and ASN session binding, similar to [Okta's admin session protection](https://sec.okta.com/protectingadminsessions/).

## What is Session Binding?

Session binding ties a user's session to network characteristics, making stolen session tokens harder to exploit:

| Mode | Description | Use Case |
|------|-------------|----------|
| **IP Binding** | Session tied to exact IP address | Strictest - for static IPs or short sessions |
| **ASN Binding** | Session tied to Autonomous System Number (ISP/network) | More lenient - allows IP changes within same ISP |

## Files

```
session-binding-middleware.js   # Main middleware
session-binding-middleware.d.ts # TypeScript definitions
session-binding-middleware.test.js # Tests (24 tests)
session-binding-demo.js         # Interactive demo server
session-binding-example.js      # Usage examples
```

## Quick Start

### Run the Demo

```bash
node session-binding-demo.js
```

Open http://localhost:3000

### Run Tests

```bash
node session-binding-middleware.test.js
```

## Demo Guide

The demo simulates session binding from localhost by using spoofed IPs via `X-Forwarded-For` headers.

### Demo Flow

1. **Select Mode** - Choose IP Binding or ASN Binding
2. **Login** - Creates a session bound to a simulated public IP (98.45.67.89, Comcast AS7922)
3. **Access Protected** - Tests access with the current (or spoofed) IP
4. **Spoof Buttons** - Set a different IP to test with:
   - **Same ASN** - Sets IP to 73.15.200.100 (also Comcast AS7922)
   - **Different ASN** - Sets IP to 8.8.8.8 (Google AS15169)
5. **Reset IP** - Clears the spoofed IP back to original

### Expected Results

**IP Mode:**
| Scenario | Result |
|----------|--------|
| Same IP | Allowed |
| Any different IP | Blocked |

**ASN Mode:**
| Scenario | Result |
|----------|--------|
| Same IP | Allowed |
| Different IP, same ASN | Allowed |
| Different IP, different ASN | Blocked |

### Lookup ASN

Click "Lookup ASN" to query the ASN for any IP address using the ip-api.com service.

## Usage in Your App

### Basic Usage

```javascript
const { createSessionBindingMiddleware } = require('./session-binding-middleware');

// Apply to all routes
app.use(createSessionBindingMiddleware({
  mode: 'asn', // 'ip', 'asn', or 'both'
}));
```

### Protect Admin Routes Only

```javascript
const { createSessionBindingMiddleware } = require('./session-binding-middleware');

const adminBinding = createSessionBindingMiddleware({
  mode: 'ip', // Stricter for admins
  excludePaths: ['/admin/login'],
});

app.use('/admin', adminBinding);
```

### Configuration Options

```javascript
createSessionBindingMiddleware({
  // Binding mode
  mode: 'asn', // 'ip', 'asn', or 'both'

  // Paths to skip
  excludePaths: ['/health', '/public/'],

  // What to do on violation
  violationAction: 'destroy', // 'destroy' or 'deny'

  // Custom violation handler
  onViolation: (req, res, next, details) => {
    console.log('Violation:', details);
    res.status(403).json({ error: 'Session invalidated' });
  },

  // Trust proxy headers
  trustProxy: true,
  ipHeaders: ['x-forwarded-for', 'cf-connecting-ip'],

  // ASN lookup configuration
  asnLookup: {
    provider: 'ipapi', // 'ipapi' or 'ipinfo'
    apiKey: null,      // Required for ipinfo
    cache: true,
    cacheTTL: 3600000, // 1 hour
  },
});
```

## How It Works

1. **First Request**: When a session is created, the middleware records the client's IP and/or ASN
2. **Subsequent Requests**: The middleware compares the current IP/ASN against the stored values
3. **Violation**: If they don't match, the session is destroyed or the request is denied

### Private IP Handling

Private IPs (localhost, 192.168.x.x, 10.x.x.x, etc.) are assigned ASN `PRIVATE`. Any request from a public IP to a session bound to `PRIVATE` (or vice versa) is blocked.

## API Reference

### `createSessionBindingMiddleware(config)`

Creates Express middleware for session binding.

### `bindSession(req, config)`

Manually bind a session (useful for binding at login time).

```javascript
app.post('/login', async (req, res) => {
  // ... authenticate ...
  await bindSession(req, { mode: 'asn' });
});
```

### `clearBinding(req, config)`

Remove binding data from a session.

### `getClientIP(req, config)`

Extract client IP from request headers.

## ASN Lookup Providers

The middleware uses external APIs to look up ASN information for IP addresses.

| Provider | Free Tier | API Key | Protocol |
|----------|-----------|---------|----------|
| **ip-api.com** (default) | 45 requests/min | Not required | HTTP only |
| **ipinfo.io** | 50k requests/month | Optional | HTTPS |

### Rate Limiting

The built-in LRU cache (enabled by default) helps stay under rate limits:

```javascript
asnLookup: {
  cache: true,
  cacheTTL: 3600000, // 1 hour
  cacheMaxSize: 10000,
}
```

### Production Recommendations

For high-traffic production use, consider:

1. **Local MaxMind database** - Download [GeoLite2-ASN](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) (free, no rate limits)
2. **ipinfo.io with API key** - Higher limits, HTTPS support
3. **Increase cache TTL** - ASN assignments rarely change

Example with ipinfo.io:

```javascript
createSessionBindingMiddleware({
  mode: 'asn',
  asnLookup: {
    provider: 'ipinfo',
    apiKey: process.env.IPINFO_API_KEY,
  },
});
```

## Security Considerations

- Session binding is a defense-in-depth measure, not a complete solution
- Attackers on the same network (same ASN) can still use stolen tokens in ASN mode
- Consider combining with:
  - Short session timeouts
  - Phishing-resistant MFA (WebAuthn/FIDO2)
  - Device binding
  - Step-up authentication for sensitive actions

## License

MIT
