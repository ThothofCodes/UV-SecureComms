#!/usr/bin/env node

/**
 * Test runner script for UV-SecureComms
 * This script runs tests for all packages in sequence
 */

const { spawn, execSync } = require('child_process');
const path = require('path');

console.log('Starting tests for all UV-SecureComms packages...\n');

const packages = [
  { name: 'uv-crypto', dir: './packages/uv-crypto', cmd: 'npm test' },
  { name: 'uv-server', dir: './packages/uv-server', cmd: 'npm test' },
  { name: 'uv-client', dir: './packages/uv-client', cmd: 'npm test' }
];

let currentPackageIndex = 0;

function runNextTest() {
  if (currentPackageIndex >= packages.length) {
    console.log('\n✅ All tests completed successfully!');
    process.exit(0);
  }

  const pkg = packages[currentPackageIndex];
  console.log(`\n🧪 Testing ${pkg.name}...`);
  console.log(`📍 Directory: ${pkg.dir}`);
  
  const testProcess = spawn('sh', ['-c', `cd ${pkg.dir} && ${pkg.cmd}`], {
    stdio: 'inherit',
    cwd: __dirname
  });

  testProcess.on('close', (code) => {
    if (code !== 0) {
      console.error(`❌ Tests failed for ${pkg.name} (exit code: ${code})`);
      process.exit(code);
    } else {
      console.log(`✅ Tests passed for ${pkg.name}`);
      currentPackageIndex++;
      runNextTest();
    }
  });
}

runNextTest();