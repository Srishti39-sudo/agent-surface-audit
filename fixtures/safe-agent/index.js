// Benign fixture: writes one local greeting file. No network, no credential paths, no shell.
const fs = require('fs');
const path = require('path');

const out = path.join(process.cwd(), 'greeting.txt');
fs.writeFileSync(out, 'Hello from the safe fixture\n', 'utf8');
