// Test Helpers - مساعدات الاختبار
// استخدم هذه الدوال في Console لتسهيل الاختبار
//
// HOW TO USE: open the BugTrail Workspace tab (app.html), press F12 → Console, paste this whole
// file and press Enter. It must run on an extension page — chrome.runtime messages sent from a
// normal website's console are rejected by background.js.

const TEST = {
  // 1️⃣ معرفات وهمية للاختبار
  mockIds: [
    { value: '1', type: 'numeric', field: 'user_id' },
    { value: '2', type: 'numeric', field: 'user_id' },
    { value: '3', type: 'numeric', field: 'user_id' },
    { value: 'admin', type: 'slug', field: 'username' },
    { value: 'user', type: 'slug', field: 'username' },
    { value: '550e8400-e29b-41d4-a716-446655440000', type: 'uuid', field: 'id' },
    { value: '550e8400-e29b-41d4-a716-446655440001', type: 'uuid', field: 'id' },
  ],

  // 2️⃣ IDOR Finding وهمي
  mockIdorFinding: {
    id: 'finding-test-idor-1',
    title: 'Potential IDOR — Cross-Account Data Exposure',
    category: 'IDOR',
    status: 'Potential',
    endpoint: '/api/users/{id}',
    method: 'GET',
    severity: 'high',
    confidence: 'medium',
    originalIdentifier: '1',
    modifiedIdentifier: '2',
    sourceIdentity: 'admin',
    targetIdentity: 'user',
    impact: 'User can access another user data by changing ID',
    remediation: 'Implement object-level authorization',
    reproduction: ['Capture baseline GET /api/users/1', 'Replace with /api/users/2', 'Observe full access'],
    createdAt: Date.now(),
    updatedAt: Date.now(),
  },

  // 3️⃣ طلب وهمي
  mockRequest: {
    id: 'req-test-1',
    method: 'GET',
    url: 'https://churro3000.github.io/idor-auth-lab/api/users/1',
    path: '/api/users/1',
    host: 'churro3000.github.io',
    status: 200,
    contentType: 'application/json',
    durationMs: 234,
    timestamp: Date.now(),
    type: 'xhr',
    identity: 'admin',
    queryKeys: ['id'],
    bodyKeys: [],
    responseHeaders: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'Content-Length', value: '1024' },
    ],
    identifiers: [{ id: 'numeric:1', field: 'id', location: 'path[3]' }],
  },

  // 4️⃣ طلبات متعددة
  mockRequests: [
    {
      id: 'req-test-1',
      method: 'GET',
      url: 'https://api.test.com/users/1',
      status: 200,
      timestamp: Date.now() - 10000,
      path: '/users/1',
      host: 'api.test.com',
    },
    {
      id: 'req-test-2',
      method: 'GET',
      url: 'https://api.test.com/users/2',
      status: 403,
      timestamp: Date.now() - 5000,
      path: '/users/2',
      host: 'api.test.com',
    },
    {
      id: 'req-test-3',
      method: 'POST',
      url: 'https://api.test.com/files',
      status: 201,
      timestamp: Date.now(),
      path: '/files',
      host: 'api.test.com',
    },
  ],

  // 5️⃣ طباعة معلومات الحالة
  printStatus: function () {
    console.log(
      '%c🔧 BugTrail Test Helpers Loaded',
      'color: green; font-size: 14px; font-weight: bold'
    );
    console.log('Available functions:');
    console.log('  TEST.createMockExploit()     - Create a mock exploit');
    console.log('  TEST.createMockFinding()     - Create a mock finding');
    console.log('  TEST.createMockRequests()    - Create mock requests');
    console.log('  TEST.generateMockReport()    - Generate a mock report');
    console.log('  TEST.exportToHAR()           - Export mock data to HAR');
    console.log('  TEST.exportToBurp()          - Export mock data to Burp');
    console.log('  TEST.printStatus()           - Print this message');
  },

  // 6️⃣ إنشاء exploit وهمي
  createMockExploit: function () {
    return {
      planId: 'plan-test-' + Date.now(),
      startTime: Date.now(),
      results: [
        {
          targetId: '2',
          url: 'https://api.test.com/users/2',
          status: 'success',
          statusCode: 200,
          dataSize: 2048,
          dataExposed: true,
          timestamp: Date.now(),
        },
        {
          targetId: '3',
          url: 'https://api.test.com/users/3',
          status: 'success',
          statusCode: 200,
          dataSize: 1950,
          dataExposed: true,
          timestamp: Date.now() + 100,
        },
        {
          targetId: 'admin',
          url: 'https://api.test.com/users/admin',
          status: 'blocked',
          statusCode: 403,
          dataExposed: false,
          timestamp: Date.now() + 200,
        },
      ],
      summary: { success: 2, failed: 1, errors: 0 },
      exploited: true,
      duration: 500,
      endTime: Date.now() + 500,
    };
  },

  // 7️⃣ إنشاء Finding وهمي
  createMockFinding: function () {
    return this.mockIdorFinding;
  },

  // 8️⃣ إنشاء طلبات وهمية
  createMockRequests: function () {
    return this.mockRequests;
  },

  // 9️⃣ توليد تقرير وهمي
  generateMockReport: function () {
    return {
      summary: {
        totalExploits: 1,
        totalAttempts: 3,
        successful: 2,
        blocked: 1,
        errors: 0,
        vulnerableEndpoints: 1,
        successRate: 67,
      },
      exploits: [this.createMockExploit()],
      recommendations: [
        '⚠️ CRITICAL: Multiple IDOR vulnerabilities confirmed',
        'Implement object-level authorization immediately',
        'Use UUID v4 instead of sequential IDs',
        'Log all authorization checks',
      ],
    };
  },

  // 🔟 تصدير HAR
  exportToHAR: function () {
    const har = {
      version: '1.2.0',
      creator: { name: 'BugTrail', version: '0.3.1' },
      entries: this.mockRequests.map((req) => ({
        startedDateTime: new Date(req.timestamp).toISOString(),
        time: 234,
        request: {
          method: req.method,
          url: req.url,
          httpVersion: 'HTTP/1.1',
          headers: [],
          queryString: [],
        },
        response: {
          status: req.status,
          statusText: req.status === 200 ? 'OK' : 'Forbidden',
          httpVersion: 'HTTP/1.1',
          headers: [],
        },
      })),
    };
    console.log(
      '%c✅ HAR Export:',
      'color: green; font-weight: bold'
    );
    console.log(JSON.stringify(har, null, 2));
    return har;
  },

  // 1️⃣1️⃣ تصدير Burp
  exportToBurp: function () {
    const burpXml = `<?xml version="1.0" encoding="UTF-8"?>
<items burpVersion="2024.1.1">
${this.mockRequests
  .map(
    (req) => `
  <item>
    <url>${req.url}</url>
    <method>${req.method}</method>
    <status>${req.status}</status>
    <comment>Test Export</comment>
    <highlight>yellow</highlight>
  </item>
`
  )
  .join('')}
</items>`;
    console.log('%c✅ Burp XML Export:', 'color: green; font-weight: bold');
    console.log(burpXml);
    return burpXml;
  },

  // 1️⃣2️⃣ تصدير Postman
  exportToPostman: function () {
    const collection = {
      info: {
        name: 'BugTrail Test Collection',
        schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json',
      },
      item: this.mockRequests.map((req) => ({
        name: `${req.method} ${req.path}`,
        request: {
          method: req.method,
          url: req.url,
        },
      })),
    };
    console.log(
      '%c✅ Postman Collection:',
      'color: green; font-weight: bold'
    );
    console.log(JSON.stringify(collection, null, 2));
    return collection;
  },

  // 1️⃣3️⃣ تحميل من الـ Store الحقيقي
  loadFromStore: async function () {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: 'GET_STATE' }, (response) => {
        const state = response?.state;
        console.log('%c📊 Current Store State:', 'color: blue; font-weight: bold');
        console.log('Requests:', state?.requests?.length || 0);
        console.log('Identifiers:', state?.identifiers?.length || 0);
        console.log('Findings:', state?.findings?.length || 0);
        resolve(state);
      });
    });
  },

  // 1️⃣4️⃣ الاستغلال المباشر اتشال — أعد اختبار الـ finding من Auto Review (preview + موافقة)
  testExploit: async function () {
    console.log('%cℹ️ Direct exploitation was removed: it bypassed scope, approval and the audit log.', 'color: orange; font-weight: bold');
    console.log('Open a finding → "Re-test in Auto Review", or use the Auto Review page directly.');
  },

  // 1️⃣5️⃣ اختبار التصدير
  testExport: async function (format = 'har') {
    console.log(
      `%c🧪 Testing ${format.toUpperCase()} Export...`,
      'color: orange; font-weight: bold'
    );

    const typeMap = {
      har: 'EXPORT_HAR',
      burp: 'EXPORT_BURP',
      postman: 'EXPORT_POSTMAN',
    };

    return new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: typeMap[format] }, (response) => {
        console.log(`%c✅ ${format.toUpperCase()} Export:`, 'color: green; font-weight: bold');
        console.log(response.data);
        resolve(response);
      });
    });
  },

  // 1️⃣6️⃣ قائمة أوامر سريعة
  quickStart: function () {
    console.log('%c⚡ BugTrail Quick Start Commands', 'color: purple; font-size: 16px; font-weight: bold');
    console.log('');
    console.log(
      '%c1️⃣ View Status:',
      'color: blue; font-weight: bold'
    );
    console.log('  TEST.printStatus()');
    console.log('');
    console.log(
      '%c2️⃣ View Current Data:',
      'color: blue; font-weight: bold'
    );
    console.log('  await TEST.loadFromStore()');
    console.log('');
    console.log(
      '%c4️⃣ Export to HAR:',
      'color: blue; font-weight: bold'
    );
    console.log('  await TEST.testExport("har")');
    console.log('');
    console.log(
      '%c5️⃣ Export to Burp:',
      'color: blue; font-weight: bold'
    );
    console.log('  await TEST.testExport("burp")');
    console.log('');
    console.log(
      '%c6️⃣ Export to Postman:',
      'color: blue; font-weight: bold'
    );
    console.log('  await TEST.testExport("postman")');
  },
};

globalThis.TEST = TEST;

// طباعة رسالة البداية تلقائياً عند التحميل
if (typeof chrome !== 'undefined') {
  console.log('%c✅ BugTrail Test Helpers Ready!', 'color: green; font-size: 14px; font-weight: bold');
  console.log("Type: TEST.quickStart() for help");
}
