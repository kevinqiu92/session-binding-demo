/**
 * Tests for ASN/IP Session Binding Middleware
 *
 * Run with: node session-binding-middleware.test.js
 * Or with Jest: npx jest session-binding-middleware.test.js
 */

const {
  createSessionBindingMiddleware,
  bindSession,
  clearBinding,
  getClientIP,
  LRUCache,
  _internal: { isPrivateIP, isValidIP },
} = require('./session-binding-middleware');

// Simple test runner (works without Jest)
const tests = [];
let passed = 0;
let failed = 0;

function describe(name, fn) {
  console.log(`\n\x1b[1m${name}\x1b[0m`);
  fn();
}

function it(name, fn) {
  tests.push({ name, fn });
}

function expect(actual) {
  return {
    toBe(expected) {
      if (actual !== expected) {
        throw new Error(`Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
      }
    },
    toEqual(expected) {
      if (JSON.stringify(actual) !== JSON.stringify(expected)) {
        throw new Error(`Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
      }
    },
    toBeTruthy() {
      if (!actual) {
        throw new Error(`Expected truthy value, got ${JSON.stringify(actual)}`);
      }
    },
    toBeFalsy() {
      if (actual) {
        throw new Error(`Expected falsy value, got ${JSON.stringify(actual)}`);
      }
    },
    toBeNull() {
      if (actual !== null) {
        throw new Error(`Expected null, got ${JSON.stringify(actual)}`);
      }
    },
    toBeGreaterThan(expected) {
      if (!(actual > expected)) {
        throw new Error(`Expected ${actual} to be greater than ${expected}`);
      }
    },
    toHaveBeenCalled() {
      if (!actual.called) {
        throw new Error('Expected function to have been called');
      }
    },
  };
}

// Mock request/response helpers
function createMockReq(options = {}) {
  return {
    headers: options.headers || {},
    socket: { remoteAddress: options.remoteAddress || '203.0.113.50' },
    connection: { remoteAddress: options.remoteAddress || '203.0.113.50' },
    session: options.session || {},
    sessionID: options.sessionID || 'test-session-id',
    path: options.path || '/test',
    ...options,
  };
}

function createMockRes() {
  const res = {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(data) {
      this.body = data;
      return this;
    },
    redirect(url) {
      this.redirectUrl = url;
      return this;
    },
  };
  return res;
}

// ============================================================================
// Tests
// ============================================================================

describe('LRUCache', () => {
  it('should store and retrieve values', () => {
    const cache = new LRUCache(100, 60000);
    cache.set('key1', 'value1');
    expect(cache.get('key1')).toBe('value1');
  });

  it('should return null for missing keys', () => {
    const cache = new LRUCache(100, 60000);
    expect(cache.get('nonexistent')).toBeNull();
  });

  it('should evict oldest entries when at capacity', () => {
    const cache = new LRUCache(3, 60000);
    cache.set('a', 1);
    cache.set('b', 2);
    cache.set('c', 3);
    cache.set('d', 4); // Should evict 'a'
    expect(cache.get('a')).toBeNull();
    expect(cache.get('b')).toBe(2);
    expect(cache.get('d')).toBe(4);
  });

  it('should expire entries after TTL', async () => {
    const cache = new LRUCache(100, 50); // 50ms TTL
    cache.set('key', 'value');
    expect(cache.get('key')).toBe('value');
    await new Promise(resolve => setTimeout(resolve, 60));
    expect(cache.get('key')).toBeNull();
  });
});

describe('isValidIP', () => {
  it('should validate IPv4 addresses', () => {
    expect(isValidIP('192.168.1.1')).toBeTruthy();
    expect(isValidIP('10.0.0.1')).toBeTruthy();
    expect(isValidIP('203.0.113.50')).toBeTruthy();
  });

  it('should validate IPv6 addresses', () => {
    expect(isValidIP('::1')).toBeTruthy();
    expect(isValidIP('fe80::1')).toBeTruthy();
    expect(isValidIP('2001:db8::1')).toBeTruthy();
  });

  it('should reject invalid IPs', () => {
    expect(isValidIP('not-an-ip')).toBeFalsy();
    expect(isValidIP('256.256.256.256')).toBeFalsy();
    expect(isValidIP('')).toBeFalsy();
  });
});

describe('isPrivateIP', () => {
  it('should identify private IPv4 ranges', () => {
    expect(isPrivateIP('10.0.0.1')).toBeTruthy();
    expect(isPrivateIP('10.255.255.255')).toBeTruthy();
    expect(isPrivateIP('172.16.0.1')).toBeTruthy();
    expect(isPrivateIP('172.31.255.255')).toBeTruthy();
    expect(isPrivateIP('192.168.0.1')).toBeTruthy();
    expect(isPrivateIP('192.168.255.255')).toBeTruthy();
    expect(isPrivateIP('127.0.0.1')).toBeTruthy();
  });

  it('should identify public IPv4 addresses', () => {
    expect(isPrivateIP('8.8.8.8')).toBeFalsy();
    expect(isPrivateIP('203.0.113.50')).toBeFalsy();
    expect(isPrivateIP('1.1.1.1')).toBeFalsy();
  });

  it('should identify private IPv6 addresses', () => {
    expect(isPrivateIP('::1')).toBeTruthy();
    expect(isPrivateIP('fe80::1')).toBeTruthy();
    expect(isPrivateIP('fc00::1')).toBeTruthy();
    expect(isPrivateIP('fd00::1')).toBeTruthy();
  });
});

describe('getClientIP', () => {
  it('should extract IP from x-forwarded-for header', () => {
    const req = createMockReq({
      headers: { 'x-forwarded-for': '203.0.113.50, 10.0.0.1' },
    });
    const ip = getClientIP(req, { trustProxy: true, ipHeaders: ['x-forwarded-for'] });
    expect(ip).toBe('203.0.113.50');
  });

  it('should extract IP from cf-connecting-ip header', () => {
    const req = createMockReq({
      headers: { 'cf-connecting-ip': '198.51.100.25' },
    });
    const ip = getClientIP(req, { trustProxy: true, ipHeaders: ['cf-connecting-ip'] });
    expect(ip).toBe('198.51.100.25');
  });

  it('should fall back to socket remoteAddress', () => {
    const req = createMockReq({
      headers: {},
      remoteAddress: '192.0.2.100',
    });
    const ip = getClientIP(req, { trustProxy: true, ipHeaders: [] });
    expect(ip).toBe('192.0.2.100');
  });

  it('should handle IPv6-mapped IPv4 addresses', () => {
    const req = createMockReq({
      headers: {},
      remoteAddress: '::ffff:192.168.1.1',
    });
    req.socket.remoteAddress = '::ffff:192.168.1.1';
    const ip = getClientIP(req, { trustProxy: true, ipHeaders: [] });
    expect(ip).toBe('192.168.1.1');
  });

  it('should not trust proxy headers when trustProxy is false', () => {
    const req = createMockReq({
      headers: { 'x-forwarded-for': '203.0.113.50' },
      remoteAddress: '10.0.0.1',
    });
    const ip = getClientIP(req, { trustProxy: false, ipHeaders: ['x-forwarded-for'] });
    expect(ip).toBe('10.0.0.1');
  });
});

describe('createSessionBindingMiddleware', () => {
  it('should skip binding when no session exists', async () => {
    const middleware = createSessionBindingMiddleware({ mode: 'ip' });
    const req = createMockReq({ session: null });
    const res = createMockRes();
    let nextCalled = false;

    await middleware(req, res, () => { nextCalled = true; });
    expect(nextCalled).toBeTruthy();
  });

  it('should skip excluded paths', async () => {
    const middleware = createSessionBindingMiddleware({
      mode: 'ip',
      excludePaths: ['/health', '/public/', /^\/api\/public\//],
    });

    const req1 = createMockReq({ path: '/health' });  // Exact match
    const req2 = createMockReq({ path: '/public/assets/logo.png' });  // Prefix match (ends with /)
    const req3 = createMockReq({ path: '/api/public/data' });  // Regex match
    const res = createMockRes();
    let nextCount = 0;

    await middleware(req1, res, () => { nextCount++; });
    await middleware(req2, res, () => { nextCount++; });
    await middleware(req3, res, () => { nextCount++; });

    expect(nextCount).toBe(3);
  });

  it('should establish IP binding on first request', async () => {
    const middleware = createSessionBindingMiddleware({
      mode: 'ip',
      logger: { info: () => {}, warn: () => {}, error: () => {} },
    });

    const session = {};
    const req = createMockReq({
      session,
      remoteAddress: '203.0.113.50',
    });
    const res = createMockRes();
    let nextCalled = false;

    await middleware(req, res, () => { nextCalled = true; });

    expect(nextCalled).toBeTruthy();
    expect(session.__session_bound_ip).toBe('203.0.113.50');
    expect(session.__session_binding_created_at).toBeGreaterThan(0);
  });

  it('should allow requests from same IP', async () => {
    const middleware = createSessionBindingMiddleware({
      mode: 'ip',
      logger: { info: () => {}, warn: () => {}, error: () => {} },
    });

    const session = {
      __session_bound_ip: '203.0.113.50',
      __session_binding_created_at: Date.now(),
    };
    const req = createMockReq({
      session,
      remoteAddress: '203.0.113.50',
    });
    const res = createMockRes();
    let nextCalled = false;

    await middleware(req, res, () => { nextCalled = true; });

    expect(nextCalled).toBeTruthy();
    expect(res.statusCode).toBe(200);
  });

  it('should block requests from different IP', async () => {
    const middleware = createSessionBindingMiddleware({
      mode: 'ip',
      violationAction: 'deny',
      logger: { info: () => {}, warn: () => {}, error: () => {} },
    });

    const session = {
      __session_bound_ip: '203.0.113.50',
      __session_binding_created_at: Date.now(),
    };
    const req = createMockReq({
      session,
      remoteAddress: '198.51.100.25', // Different IP
    });
    const res = createMockRes();
    let nextCalled = false;

    await middleware(req, res, () => { nextCalled = true; });

    expect(nextCalled).toBeFalsy();
    expect(res.statusCode).toBe(403);
    expect(res.body.code).toBe('SESSION_BINDING_VIOLATION');
  });

  it('should call custom violation handler', async () => {
    let violationDetails = null;
    const middleware = createSessionBindingMiddleware({
      mode: 'ip',
      logger: { info: () => {}, warn: () => {}, error: () => {} },
      onViolation: (req, res, next, details) => {
        violationDetails = details;
        res.status(401).json({ custom: 'handler' });
      },
    });

    const session = {
      __session_bound_ip: '203.0.113.50',
      __session_binding_created_at: Date.now(),
    };
    const req = createMockReq({
      session,
      remoteAddress: '198.51.100.25',
    });
    const res = createMockRes();

    await middleware(req, res, () => {});

    expect(violationDetails).toBeTruthy();
    expect(violationDetails.boundIP).toBe('203.0.113.50');
    expect(violationDetails.currentIP).toBe('198.51.100.25');
    expect(res.statusCode).toBe(401);
  });
});

describe('bindSession', () => {
  it('should manually bind session with IP', async () => {
    const session = {};
    const req = createMockReq({
      session,
      remoteAddress: '203.0.113.50',
    });

    const result = await bindSession(req, {
      mode: 'ip',
      ipHeaders: [],
      trustProxy: true,
    });

    expect(result).toBeTruthy();
    expect(session.__session_bound_ip).toBe('203.0.113.50');
  });

  it('should return false when no session exists', async () => {
    const req = createMockReq({ session: null });
    const result = await bindSession(req, { mode: 'ip' });
    expect(result).toBeFalsy();
  });
});

describe('clearBinding', () => {
  it('should remove all binding data from session', () => {
    const session = {
      __session_bound_ip: '203.0.113.50',
      __session_bound_asn: 12345,
      __session_binding_created_at: Date.now(),
      user: { id: 1 }, // Should not be removed
    };
    const req = createMockReq({ session });

    clearBinding(req);

    expect(session.__session_bound_ip).toBe(undefined);
    expect(session.__session_bound_asn).toBe(undefined);
    expect(session.__session_binding_created_at).toBe(undefined);
    expect(session.user.id).toBe(1);
  });
});

// ============================================================================
// Run tests
// ============================================================================

async function runTests() {
  console.log('\x1b[36m%s\x1b[0m', '🧪 Running Session Binding Middleware Tests\n');

  for (const test of tests) {
    try {
      await test.fn();
      console.log(`  \x1b[32m✓\x1b[0m ${test.name}`);
      passed++;
    } catch (error) {
      console.log(`  \x1b[31m✗\x1b[0m ${test.name}`);
      console.log(`    \x1b[31m${error.message}\x1b[0m`);
      failed++;
    }
  }

  console.log('\n' + '─'.repeat(50));
  console.log(`\x1b[32m${passed} passed\x1b[0m, \x1b[31m${failed} failed\x1b[0m`);

  if (failed > 0) {
    process.exit(1);
  }
}

// Run if executed directly (not imported by Jest)
if (typeof jest === 'undefined') {
  runTests();
}

// Export for Jest
module.exports = { describe, it, expect };
