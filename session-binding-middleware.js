/**
 * ASN and IP Session Binding Middleware for Node.js/Express
 *
 * Protects sessions by binding them to network characteristics (ASN or IP),
 * similar to Okta's admin session protection.
 *
 * @see https://sec.okta.com/protectingadminsessions/
 */

const https = require('https');
const http = require('http');

/**
 * Default configuration
 */
const DEFAULT_CONFIG = {
  // Binding mode: 'asn', 'ip', or 'both'
  mode: 'asn',

  // Session key names for storing binding data
  sessionKeys: {
    asn: '__session_bound_asn',
    ip: '__session_bound_ip',
    bindingCreatedAt: '__session_binding_created_at',
  },

  // Paths to skip binding checks (e.g., health checks, public assets)
  excludePaths: [],

  // Custom function to determine if binding should be enforced for this request
  shouldEnforce: null,

  // Action on binding violation: 'destroy' (destroy session) or 'deny' (return 403)
  violationAction: 'destroy',

  // Custom violation handler
  onViolation: null,

  // Logger function (defaults to console)
  logger: console,

  // ASN lookup provider configuration
  asnLookup: {
    // Built-in providers: 'ipapi', 'ipinfo', 'maxmind-geoip2'
    provider: 'ipapi',
    // API key if required by provider
    apiKey: null,
    // Cache ASN lookups (in-memory LRU)
    cache: true,
    cacheTTL: 3600000, // 1 hour
    cacheMaxSize: 10000,
  },

  // Headers to check for client IP (in priority order)
  ipHeaders: [
    'cf-connecting-ip',      // Cloudflare
    'x-real-ip',             // Nginx
    'x-forwarded-for',       // Standard proxy header
    'x-client-ip',
    'x-cluster-client-ip',
  ],

  // Trust proxy settings
  trustProxy: true,
};

/**
 * Simple LRU Cache implementation for ASN lookups
 */
class LRUCache {
  constructor(maxSize = 1000, ttl = 3600000) {
    this.maxSize = maxSize;
    this.ttl = ttl;
    this.cache = new Map();
  }

  get(key) {
    const entry = this.cache.get(key);
    if (!entry) return null;

    if (Date.now() > entry.expiresAt) {
      this.cache.delete(key);
      return null;
    }

    // Move to end (most recently used)
    this.cache.delete(key);
    this.cache.set(key, entry);
    return entry.value;
  }

  set(key, value) {
    // Remove oldest entries if at capacity
    while (this.cache.size >= this.maxSize) {
      const firstKey = this.cache.keys().next().value;
      this.cache.delete(firstKey);
    }

    this.cache.set(key, {
      value,
      expiresAt: Date.now() + this.ttl,
    });
  }

  clear() {
    this.cache.clear();
  }
}

/**
 * ASN Lookup Providers
 */
const asnProviders = {
  /**
   * ip-api.com (free tier: 45 req/min, no key required)
   */
  async ipapi(ip) {
    return new Promise((resolve, reject) => {
      // ip-api.com requires http for free tier
      http.get(`http://ip-api.com/json/${ip}?fields=as,isp,org`, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          try {
            const parsed = JSON.parse(data);
            // Extract ASN number from "AS12345 Organization Name" format
            const asnMatch = parsed.as?.match(/^AS(\d+)/);
            resolve({
              asn: asnMatch ? parseInt(asnMatch[1], 10) : null,
              asnOrg: parsed.as || null,
              isp: parsed.isp || null,
            });
          } catch (e) {
            reject(new Error(`Failed to parse ip-api response: ${e.message}`));
          }
        });
      }).on('error', reject);
    });
  },

  /**
   * ipinfo.io (free tier: 50k req/month, optional key)
   */
  async ipinfo(ip, apiKey) {
    return new Promise((resolve, reject) => {
      const options = {
        hostname: 'ipinfo.io',
        path: `/${ip}/json`,
        headers: apiKey ? { Authorization: `Bearer ${apiKey}` } : {},
      };

      https.get(options, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          try {
            const parsed = JSON.parse(data);
            // ipinfo returns org as "AS12345 Organization Name"
            const asnMatch = parsed.org?.match(/^AS(\d+)/);
            resolve({
              asn: asnMatch ? parseInt(asnMatch[1], 10) : null,
              asnOrg: parsed.org || null,
            });
          } catch (e) {
            reject(new Error(`Failed to parse ipinfo response: ${e.message}`));
          }
        });
      }).on('error', reject);
    });
  },
};

/**
 * Extract client IP from request
 */
function getClientIP(req, config) {
  if (config.trustProxy) {
    for (const header of config.ipHeaders) {
      const value = req.headers[header.toLowerCase()];
      if (value) {
        // X-Forwarded-For can contain multiple IPs; take the first (client)
        const ip = value.split(',')[0].trim();
        if (ip && isValidIP(ip)) {
          return ip;
        }
      }
    }
  }

  // Fall back to socket remote address
  const socketIP = req.socket?.remoteAddress || req.connection?.remoteAddress;

  // Handle IPv6-mapped IPv4 addresses (::ffff:192.168.1.1)
  if (socketIP?.startsWith('::ffff:')) {
    return socketIP.slice(7);
  }

  return socketIP || null;
}

/**
 * Validate IP address format
 */
function isValidIP(ip) {
  if (!ip || typeof ip !== 'string') return false;

  // IPv4 validation with range check
  const ipv4Parts = ip.split('.');
  if (ipv4Parts.length === 4) {
    return ipv4Parts.every(part => {
      const num = parseInt(part, 10);
      return /^\d{1,3}$/.test(part) && num >= 0 && num <= 255;
    });
  }

  // IPv6 (simplified check)
  const ipv6Regex = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
  return ipv6Regex.test(ip);
}

/**
 * Check if IP is private/local (skip ASN lookup for these)
 */
function isPrivateIP(ip) {
  // IPv4 private ranges
  const privateRanges = [
    /^10\./,
    /^172\.(1[6-9]|2\d|3[01])\./,
    /^192\.168\./,
    /^127\./,
    /^169\.254\./,
    /^0\./,
  ];

  // IPv6 private
  const ipv6Private = [
    /^::1$/,           // loopback
    /^fe80:/i,         // link-local
    /^fc00:/i,         // unique local
    /^fd00:/i,         // unique local
  ];

  return privateRanges.some(r => r.test(ip)) || ipv6Private.some(r => r.test(ip));
}

/**
 * Create the session binding middleware
 */
function createSessionBindingMiddleware(userConfig = {}) {
  const config = { ...DEFAULT_CONFIG, ...userConfig };
  config.sessionKeys = { ...DEFAULT_CONFIG.sessionKeys, ...userConfig.sessionKeys };
  config.asnLookup = { ...DEFAULT_CONFIG.asnLookup, ...userConfig.asnLookup };

  // Initialize ASN cache
  const asnCache = config.asnLookup.cache
    ? new LRUCache(config.asnLookup.cacheMaxSize, config.asnLookup.cacheTTL)
    : null;

  /**
   * Lookup ASN for an IP address
   */
  async function lookupASN(ip) {
    // Skip lookup for private IPs
    if (isPrivateIP(ip)) {
      return { asn: 'PRIVATE', asnOrg: 'Private Network' };
    }

    // Check cache
    if (asnCache) {
      const cached = asnCache.get(ip);
      if (cached) return cached;
    }

    // Perform lookup
    const provider = asnProviders[config.asnLookup.provider];
    if (!provider) {
      throw new Error(`Unknown ASN provider: ${config.asnLookup.provider}`);
    }

    const result = await provider(ip, config.asnLookup.apiKey);

    // Cache result
    if (asnCache && result.asn) {
      asnCache.set(ip, result);
    }

    return result;
  }

  /**
   * Handle binding violation
   */
  async function handleViolation(req, res, next, details) {
    const log = config.logger;

    log.warn('[SessionBinding] Violation detected:', {
      ip: details.currentIP,
      sessionIP: details.boundIP,
      asn: details.currentASN,
      sessionASN: details.boundASN,
      path: req.path,
      sessionId: req.sessionID,
    });

    // Custom violation handler
    if (config.onViolation) {
      return config.onViolation(req, res, next, details);
    }

    // Default violation handling
    if (config.violationAction === 'destroy' && req.session) {
      return req.session.destroy((err) => {
        if (err) {
          log.error('[SessionBinding] Failed to destroy session:', err);
        }
        res.status(403).json({
          error: 'Session binding violation',
          message: 'Your network location has changed. Please sign in again.',
          code: 'SESSION_BINDING_VIOLATION',
        });
      });
    }

    res.status(403).json({
      error: 'Session binding violation',
      message: 'Your network location has changed. Please sign in again.',
      code: 'SESSION_BINDING_VIOLATION',
    });
  }

  /**
   * The actual middleware function
   */
  return async function sessionBindingMiddleware(req, res, next) {
    // Skip if no session
    if (!req.session) {
      return next();
    }

    // Check excluded paths
    if (config.excludePaths.some(p => {
      if (typeof p === 'string') {
        // Exact match only, or prefix match for paths ending in / (but not just "/")
        if (req.path === p) return true;
        if (p.length > 1 && p.endsWith('/') && req.path.startsWith(p)) return true;
        return false;
      }
      if (p instanceof RegExp) return p.test(req.path);
      return false;
    })) {
      return next();
    }

    // Custom enforcement check
    if (config.shouldEnforce && !config.shouldEnforce(req)) {
      return next();
    }

    const clientIP = getClientIP(req, config);
    if (!clientIP) {
      config.logger.warn('[SessionBinding] Could not determine client IP');
      return next();
    }

    const { asn: asnKey, ip: ipKey, bindingCreatedAt: createdKey } = config.sessionKeys;
    const mode = config.mode;

    try {
      // Get current ASN if needed
      let currentASN = null;
      if (mode === 'asn' || mode === 'both') {
        const asnInfo = await lookupASN(clientIP);
        currentASN = asnInfo.asn;
      }

      // Check if session already has binding
      const hasBinding = req.session[createdKey] != null;

      if (!hasBinding) {
        // First request - establish binding
        if (mode === 'ip' || mode === 'both') {
          req.session[ipKey] = clientIP;
        }
        if (mode === 'asn' || mode === 'both') {
          req.session[asnKey] = currentASN;
        }
        req.session[createdKey] = Date.now();

        config.logger.info('[SessionBinding] Binding established:', {
          ip: clientIP,
          asn: currentASN,
          mode,
          sessionId: req.sessionID,
        });

        return next();
      }

      // Validate binding
      const boundIP = req.session[ipKey];
      const boundASN = req.session[asnKey];

      let violation = false;
      const details = {
        currentIP: clientIP,
        boundIP,
        currentASN,
        boundASN,
        mode,
      };

      if (mode === 'ip' || mode === 'both') {
        if (boundIP && clientIP !== boundIP) {
          violation = true;
          details.violationType = 'ip';
        }
      }

      if ((mode === 'asn' || mode === 'both') && !violation) {
        if (boundASN && currentASN !== boundASN) {
          // Special handling: if bound to PRIVATE network, any public IP is a violation
          // and vice versa - if bound to public ASN, private IPs are violations
          const boundIsPrivate = boundASN === 'PRIVATE';
          const currentIsPrivate = currentASN === 'PRIVATE';

          if (boundIsPrivate !== currentIsPrivate || (!boundIsPrivate && !currentIsPrivate && boundASN !== currentASN)) {
            violation = true;
            details.violationType = 'asn';
          }
        }
      }

      if (violation) {
        return handleViolation(req, res, next, details);
      }

      // Attach binding info to request for logging/debugging
      req.sessionBinding = {
        ip: boundIP || clientIP,
        asn: boundASN || currentASN,
        createdAt: req.session[createdKey],
      };

      next();
    } catch (error) {
      config.logger.error('[SessionBinding] Error during binding check:', error);
      // Fail open by default to avoid blocking legitimate requests on lookup failures
      next();
    }
  };
}

/**
 * Helper middleware to apply binding only to specific routes (e.g., admin routes)
 */
function bindAdminSessions(config = {}) {
  const middleware = createSessionBindingMiddleware(config);

  return function adminSessionBinding(req, res, next) {
    // Check if user is admin (customize this check for your app)
    const isAdmin = req.session?.user?.isAdmin ||
                    req.session?.user?.role === 'admin' ||
                    req.session?.isAdmin;

    if (!isAdmin) {
      return next();
    }

    return middleware(req, res, next);
  };
}

/**
 * Utility to manually bind a session (e.g., after login)
 */
async function bindSession(req, config = {}) {
  const mergedConfig = { ...DEFAULT_CONFIG, ...config };
  const clientIP = getClientIP(req, mergedConfig);

  if (!clientIP || !req.session) {
    return false;
  }

  const { asn: asnKey, ip: ipKey, bindingCreatedAt: createdKey } = mergedConfig.sessionKeys;

  // Set IP binding
  if (mergedConfig.mode === 'ip' || mergedConfig.mode === 'both') {
    req.session[ipKey] = clientIP;
  }

  // Set ASN binding
  if (mergedConfig.mode === 'asn' || mergedConfig.mode === 'both') {
    if (!isPrivateIP(clientIP)) {
      const provider = asnProviders[mergedConfig.asnLookup.provider];
      const asnInfo = await provider(clientIP, mergedConfig.asnLookup.apiKey);
      req.session[asnKey] = asnInfo.asn;
    } else {
      req.session[asnKey] = 'PRIVATE';
    }
  }

  req.session[createdKey] = Date.now();

  return true;
}

/**
 * Utility to clear session binding
 */
function clearBinding(req, config = {}) {
  const mergedConfig = { ...DEFAULT_CONFIG, ...config };
  const { asn: asnKey, ip: ipKey, bindingCreatedAt: createdKey } = mergedConfig.sessionKeys;

  if (req.session) {
    delete req.session[asnKey];
    delete req.session[ipKey];
    delete req.session[createdKey];
  }
}

module.exports = {
  createSessionBindingMiddleware,
  bindAdminSessions,
  bindSession,
  clearBinding,
  getClientIP,
  LRUCache,
  // Export for testing
  _internal: {
    isPrivateIP,
    isValidIP,
    asnProviders,
  },
};
