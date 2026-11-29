/**
 * BugTrail Test Server
 * Node.js server to serve test responses for all BugTrail features
 *
 * Usage: node test-server.js
 * Then open: http://localhost:3000/test-website.html
 */

const http = require('http');
const url = require('url');
const fs = require('fs');
const path = require('path');

// Test data
const testUsers = {
  1: {
    id: 1,
    name: 'John Doe',
    email: 'john@example.com',
    role: 'user',
    uuid: '550e8400-e29b-41d4-a716-446655440001'
  },
  2: {
    id: 2,
    name: 'Jane Smith',
    email: 'jane@example.com',
    role: 'admin',
    password: 'SecurePass123', // ⚠️ SENSITIVE - Should not be in response
    uuid: '550e8400-e29b-41d4-a716-446655440002'
  },
  3: {
    id: 3,
    name: 'Admin User',
    email: 'admin@example.com',
    role: 'superadmin',
    password: 'AdminPassword456', // ⚠️ SENSITIVE
    api_key: 'sk_live_1234567890abcdef', // ⚠️ SENSITIVE
    uuid: '550e8400-e29b-41d4-a716-446655440003'
  }
};

const testOrders = {
  1001: {
    order_id: 1001,
    owner: 1,
    total: 500,
    items: [
      { product_id: 101, quantity: 2, price: 250 }
    ],
    created_at: '2026-11-01T10:00:00Z'
  },
  1002: {
    order_id: 1002,
    owner: 2,
    total: 1000,
    items: [
      { product_id: 102, quantity: 1, price: 1000 }
    ],
    created_at: '2026-11-02T10:00:00Z'
  },
  1003: {
    order_id: 1003,
    owner: 3,
    total: 5000,
    items: [
      { product_id: 103, quantity: 5, price: 1000 }
    ],
    created_at: '2026-11-03T10:00:00Z',
    admin_notes: 'VIP customer - priority shipping'
  }
};

// Content types
const mimeTypes = {
  '.html': 'text/html',
  '.js': 'application/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.png': 'image/png',
  '.jpg': 'image/jpeg'
};

// Helper functions
function getContentType(filePath) {
  const ext = path.extname(filePath);
  return mimeTypes[ext] || 'application/octet-stream';
}

function parseQueryParams(queryString) {
  const params = {};
  if (!queryString) return params;

  queryString.split('&').forEach(param => {
    const [key, value] = param.split('=');
    params[key] = decodeURIComponent(value || '');
  });

  return params;
}

function parseJSONBody(body) {
  try {
    return JSON.parse(body);
  } catch {
    return {};
  }
}

function sendJSON(res, statusCode, data) {
  res.writeHead(statusCode, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
  res.end(JSON.stringify(data, null, 2));
}

function sendFile(res, filePath) {
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('404 Not Found');
    } else {
      res.writeHead(200, { 'Content-Type': getContentType(filePath) });
      res.end(data);
    }
  });
}

// Main request handler
function handleRequest(req, res) {
  const urlParts = url.parse(req.url, true);
  const pathname = urlParts.pathname;
  const query = urlParts.query;
  let body = '';

  // Enable CORS
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  // Handle OPTIONS requests
  if (req.method === 'OPTIONS') {
    res.writeHead(200);
    res.end();
    return;
  }

  // Collect body data
  req.on('data', chunk => {
    body += chunk.toString();
  });

  req.on('end', () => {
    console.log(`${req.method} ${pathname}`);

    // 1. IDOR - Users Endpoint
    // Single path segment only (and not "update"), so /api/users/update and /api/users/{id}/role
    // reach their own handlers below instead of being swallowed here.
    if (req.method === 'GET' && pathname.match(/^\/api\/users\/(?!update$)([^/]+)$/)) {
      const userId = pathname.match(/^\/api\/users\/([^/]+)$/)[1];

      // Try to find user by ID or UUID
      let user = testUsers[parseInt(userId)];
      if (!user) {
        for (const uid in testUsers) {
          if (testUsers[uid].uuid === userId) {
            user = testUsers[uid];
            break;
          }
        }
      }

      if (user) {
        sendJSON(res, 200, user);
      } else {
        sendJSON(res, 404, { error: 'User not found' });
      }
      return;
    }

    // 2. IDOR - Orders Endpoint
    // Single path segment only, so /api/orders/{id}/update reaches its own handler below.
    if (req.method === 'GET' && pathname.match(/^\/api\/orders\/([^/]+)$/)) {
      const orderId = pathname.match(/^\/api\/orders\/([^/]+)$/)[1];
      const order = testOrders[orderId];

      if (order) {
        sendJSON(res, 200, order);
      } else {
        sendJSON(res, 404, { error: 'Order not found' });
      }
      return;
    }

    // 3. Documents - UUID Endpoint
    if (pathname.match(/^\/api\/documents\/(.+)$/)) {
      const docId = pathname.match(/^\/api\/documents\/(.+)$/)[1];
      sendJSON(res, 200, {
        document_id: docId,
        title: 'Test Document',
        content: 'This is a test document',
        created_by: 1,
        uuid: docId
      });
      return;
    }

    // 4. Posts - Numeric ID with Query Params
    if (pathname === '/api/posts') {
      const post_id = query.post_id || '42';
      const user_id = query.user_id || '1';
      const org_id = query.org_id || '100';

      sendJSON(res, 200, {
        post_id: parseInt(post_id),
        user_id: parseInt(user_id),
        org_id: parseInt(org_id),
        title: 'Test Post',
        content: 'This is a test post',
        author: parseInt(user_id)
      });
      return;
    }

    // 5. GraphQL Endpoint
    if (pathname === '/graphql') {
      const payload = parseJSONBody(body);
      const variables = payload.variables || {};

      sendJSON(res, 200, {
        data: {
          user: {
            id: variables.userId || '550e8400-e29b-41d4-a716-446655440000',
            name: 'John Doe',
            email: 'john@example.com',
            posts: [
              { id: variables.postId || 123, title: 'First Post' }
            ]
          }
        }
      });
      return;
    }

    // 6. Admin Access (should be forbidden)
    if (pathname === '/api/admin/settings') {
      sendJSON(res, 403, {
        error: 'Unauthorized access',
        message: 'Admin access required'
      });
      return;
    }

    // 7. User Role Endpoint
    if (pathname.match(/^\/api\/users\/(\d+)\/role$/)) {
      const userId = parseInt(pathname.match(/^\/api\/users\/(\d+)\/role$/)[1]);
      const user = testUsers[userId];

      if (user) {
        sendJSON(res, 200, {
          user_id: userId,
          role: user.role,
          permissions: ['read', 'write']
        });
      } else {
        sendJSON(res, 404, { error: 'User not found' });
      }
      return;
    }

    // 8. Update User Endpoint
    if (pathname === '/api/users/update' && req.method === 'POST') {
      const payload = parseJSONBody(body);

      // Simulate accepting mass assignment of role
      sendJSON(res, 200, {
        id: 1,
        name: payload.name || 'John Doe',
        email: payload.email || 'john@example.com',
        role: payload.role || 'user', // ⚠️ Vulnerable - accepts role
        updated: true
      });
      return;
    }

    // 9. Update Order Price
    if (pathname.match(/^\/api\/orders\/(.+)\/update$/) && req.method === 'POST') {
      const orderId = pathname.match(/^\/api\/orders\/(.+)\/update$/)[1];
      const payload = parseJSONBody(body);
      const order = testOrders[orderId];

      if (order) {
        sendJSON(res, 200, {
          ...order,
          price: payload.price || order.total // ⚠️ Vulnerable - accepts price change
        });
      } else {
        sendJSON(res, 404, { error: 'Order not found' });
      }
      return;
    }

    // 10. Integrations - API Keys Endpoint
    if (pathname === '/api/integrations') {
      sendJSON(res, 200, {
        integrations: [
          {
            name: 'Stripe',
            api_key: 'sk_live_1234567890abcdef' // ⚠️ SENSITIVE
          },
          {
            name: 'AWS',
            api_key: 'AKIAIOSFODNN7EXAMPLE' // ⚠️ SENSITIVE
          },
          {
            name: 'GitHub',
            api_key: 'ghp_1234567890abcdefghijklmnopqrstuvwxyz' // ⚠️ SENSITIVE
          }
        ]
      });
      return;
    }

    // 11. Auth Tokens - JWT Endpoint
    if (pathname === '/api/auth/tokens') {
      sendJSON(res, 200, {
        tokens: {
          access_token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c', // ⚠️ SENSITIVE
          refresh_token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZXhwIjoyNTI2MjM5MDIyfQ.Z3bZ4mYk2w1Z3bZ4mYk2w1Z3bZ4mYk2w1Z3bZ4mYk2w' // ⚠️ SENSITIVE
        }
      });
      return;
    }

    // 12. Comments Endpoint
    if (pathname === '/api/comments' && req.method === 'POST') {
      const payload = parseJSONBody(body);

      sendJSON(res, 200, {
        id: 101,
        text: payload.text,
        user_id: payload.user_id,
        timestamp: payload.timestamp,
        created: true
      });
      return;
    }

    // 13. Search Endpoint with Query Params
    if (pathname === '/api/search') {
      sendJSON(res, 200, {
        query: query.query,
        user_id: query.user_id,
        org_id: query.org_id,
        post_id: query.post_id,
        results: []
      });
      return;
    }

    // 14. Auth Callback with Sensitive Data
    if (pathname === '/api/auth/callback') {
      res.writeHead(302, {
        'Location': 'http://localhost:3000/?token=' + query.token + '&user_id=' + query.user_id
      });
      res.end();
      return;
    }

    // 15. Profile Page with HTML Attributes
    if (pathname === '/api/page/profile') {
      const html = `
        <!DOCTYPE html>
        <html>
        <head>
          <title>Profile</title>
        </head>
        <body>
          <div class="profile"
               data-user-id="550e8400-e29b-41d4-a716-446655440001"
               data-org-id="550e8400-e29b-41d4-a716-446655440100">
            <h1>User Profile</h1>
            <a href="/user/550e8400-e29b-41d4-a716-446655440001">View Profile</a>
            <a href="/org/550e8400-e29b-41d4-a716-446655440100">View Organization</a>
          </div>
        </body>
        </html>
      `;
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(html);
      return;
    }

    // 16. Complex Endpoint
    if (pathname === '/api/complex' && req.method === 'POST') {
      const payload = parseJSONBody(body);

      sendJSON(res, 200, {
        status: 'created',
        data: {
          user_id: payload.user_id,
          org_id: payload.org_id,
          name: payload.name,
          email: payload.email,
          role: payload.role,
          api_key: payload.api_key,
          password: payload.password // ⚠️ All sensitive data accepted
        }
      });
      return;
    }

    // 17. CRUD Items
    if (pathname === '/api/items' && req.method === 'POST') {
      const payload = parseJSONBody(body);
      sendJSON(res, 200, {
        id: 1001,
        name: payload.name,
        price: payload.price,
        created: true
      });
      return;
    }

    if (pathname.match(/^\/api\/items\/(.+)$/) && req.method === 'GET') {
      const itemId = pathname.match(/^\/api\/items\/(.+)$/)[1];
      sendJSON(res, 200, {
        id: itemId,
        name: 'Test Item',
        price: 100
      });
      return;
    }

    if (pathname.match(/^\/api\/items\/(.+)\/update$/) && req.method === 'POST') {
      const itemId = pathname.match(/^\/api\/items\/(.+)\/update$/)[1];
      const payload = parseJSONBody(body);

      sendJSON(res, 200, {
        id: itemId,
        name: payload.name,
        price: payload.price,
        updated: true
      });
      return;
    }

    if (pathname.match(/^\/api\/items\/(.+)$/) && req.method === 'DELETE') {
      const itemId = pathname.match(/^\/api\/items\/(.+)$/)[1];
      sendJSON(res, 200, {
        id: itemId,
        deleted: true
      });
      return;
    }

    // 19. Simple cookie login (deliberately weak cookie: no HttpOnly / SameSite) — passive cookie check
    if (pathname === '/api/login') {
      const uid = parseInt(query.user, 10) || 1;
      if (!testUsers[uid]) { sendJSON(res, 404, { error: 'User not found' }); return; }
      res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': `sessionid=sess-${uid}-${Date.now().toString(36)}; Path=/` });
      res.end(JSON.stringify({ ok: true, loggedInAs: { id: uid, name: testUsers[uid].name } }, null, 2));
      return;
    }
    if (pathname === '/api/logout') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'sessionid=; Path=/; Max-Age=0' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    // 20. Protected endpoint: requires the session cookie (correct behaviour — "Check without login"
    //     should report it as "login required"), unlike /api/users/{id} which has no auth at all.
    if (pathname === '/api/me') {
      const m = /(?:^|;\s*)sessionid=sess-(\d+)-/.exec(req.headers.cookie || '');
      const user = m && testUsers[parseInt(m[1], 10)];
      if (!user) { sendJSON(res, 401, { error: 'Login required' }); return; }
      sendJSON(res, 200, { id: user.id, name: user.name, email: user.email, role: user.role });
      return;
    }

    // 21. Verbose error: leaks a Node.js stack trace (passive error-disclosure check)
    if (pathname === '/api/debug/error') {
      res.writeHead(500, { 'Content-Type': 'text/plain', 'X-Powered-By': 'Express' });
      res.end('TypeError: Cannot read properties of undefined (reading \'id\')\n    at getInvoice (/app/src/routes/invoices.js:42:17)\n    at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)\n');
      return;
    }

    // 18. Serve test website HTML
    if (pathname === '/' || pathname === '/test-website.html') {
      const testWebsitePath = path.join(__dirname, 'test-website.html');
      sendFile(res, testWebsitePath);
      return;
    }

    // Default 404
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Endpoint not found', path: pathname }));
  });
}

// Create and start server
const PORT = process.env.PORT || 3000;
const server = http.createServer(handleRequest);

server.listen(PORT, () => {
  console.log(`\n🚀 BugTrail Test Server Running!\n`);
  console.log(`📍 Test Website: http://localhost:${PORT}/test-website.html`);
  console.log(`📡 API Base: http://localhost:${PORT}/api/\n`);
  console.log(`Available Endpoints:`);
  console.log(`  GET  /api/users/{id}`);
  console.log(`  GET  /api/orders/{id}`);
  console.log(`  GET  /api/documents/{uuid}`);
  console.log(`  GET  /api/posts?post_id=X&user_id=Y&org_id=Z`);
  console.log(`  POST /graphql`);
  console.log(`  GET  /api/admin/settings (403 Forbidden)`);
  console.log(`  GET  /api/integrations (API Keys)`);
  console.log(`  GET  /api/auth/tokens (JWT Tokens)`);
  console.log(`  GET  /api/page/profile (HTML Attributes)\n`);
  console.log(`Press Ctrl+C to stop the server\n`);
});
