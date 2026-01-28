/**
 * Example usage of the ASN/IP Session Binding Middleware
 */

const express = require('express');
const session = require('express-session');
const {
  createSessionBindingMiddleware,
  bindAdminSessions,
  bindSession,
  clearBinding,
} = require('./session-binding-middleware');

const app = express();

// Session configuration
app.use(session({
  secret: 'your-secret-key',
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    maxAge: 24 * 60 * 60 * 1000, // 24 hours
  },
}));

// ============================================================================
// Option 1: Apply ASN binding to ALL routes
// ============================================================================

app.use(createSessionBindingMiddleware({
  mode: 'asn', // 'asn', 'ip', or 'both'

  // Paths to exclude from binding checks
  excludePaths: [
    '/health',
    '/api/public/',
    /^\/static\//,
  ],

  // Custom logging
  logger: {
    info: (...args) => console.log('[Binding]', ...args),
    warn: (...args) => console.warn('[Binding]', ...args),
    error: (...args) => console.error('[Binding]', ...args),
  },
}));


// ============================================================================
// Option 2: Apply stricter IP binding only to admin routes
// ============================================================================

// Admin routes with IP binding
app.use('/admin', createSessionBindingMiddleware({
  mode: 'ip', // Stricter: exact IP match
  violationAction: 'destroy',
  onViolation: (req, res, next, details) => {
    // Log security event
    console.error('SECURITY: Admin session hijack attempt', {
      sessionId: req.sessionID,
      originalIP: details.boundIP,
      attemptedIP: details.currentIP,
      path: req.path,
      timestamp: new Date().toISOString(),
    });

    // Destroy session and redirect to login
    req.session.destroy(() => {
      res.redirect('/login?error=session_expired');
    });
  },
}));


// ============================================================================
// Option 3: Conditional binding based on user role
// ============================================================================

app.use(bindAdminSessions({
  mode: 'both', // Require both ASN and IP to match
}));


// ============================================================================
// Option 4: Manual binding at login time
// ============================================================================

app.post('/login', async (req, res) => {
  // ... authenticate user ...

  // After successful authentication, bind the session
  req.session.user = { id: 123, email: 'user@example.com', isAdmin: true };

  // Manually establish binding
  await bindSession(req, {
    mode: 'asn',
    asnLookup: {
      provider: 'ipinfo',
      apiKey: process.env.IPINFO_API_KEY,
    },
  });

  res.json({ success: true });
});

app.post('/logout', (req, res) => {
  // Clear binding before destroying session
  clearBinding(req);

  req.session.destroy(() => {
    res.json({ success: true });
  });
});


// ============================================================================
// Option 5: Different binding modes for different user types
// ============================================================================

const strictBinding = createSessionBindingMiddleware({
  mode: 'both',
  violationAction: 'destroy',
});

const relaxedBinding = createSessionBindingMiddleware({
  mode: 'asn',
  violationAction: 'deny',
});

app.use((req, res, next) => {
  if (req.session?.user?.isAdmin) {
    return strictBinding(req, res, next);
  } else if (req.session?.user) {
    return relaxedBinding(req, res, next);
  }
  next();
});


// ============================================================================
// Option 6: Using with custom ASN provider (MaxMind GeoIP2)
// ============================================================================

// First install: npm install @maxmind/geoip2-node
// Download the GeoLite2-ASN database from MaxMind

/*
const { Reader } = require('@maxmind/geoip2-node');

// Add custom provider
const customProviders = {
  async 'maxmind-local'(ip) {
    const reader = await Reader.open('/path/to/GeoLite2-ASN.mmdb');
    const response = reader.asn(ip);
    return {
      asn: response.autonomousSystemNumber,
      asnOrg: response.autonomousSystemOrganization,
    };
  },
};

// Register the provider (you'd need to modify the middleware to support this)
app.use(createSessionBindingMiddleware({
  mode: 'asn',
  asnLookup: {
    provider: 'maxmind-local',
    cache: true,
  },
}));
*/


// ============================================================================
// Example routes
// ============================================================================

app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.get('/api/me', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  res.json({
    user: req.session.user,
    sessionBinding: req.sessionBinding, // Attached by middleware
  });
});

app.get('/admin/dashboard', (req, res) => {
  res.json({
    message: 'Admin dashboard',
    sessionBinding: req.sessionBinding,
  });
});

// Error handler
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
