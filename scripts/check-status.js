#!/usr/bin/env node

/**
 * Status checker script for UV-SecureComms
 * This script checks the status of all packages
 */

const fs = require('fs');
const path = require('path');

console.log('🔍 Checking status of UV-SecureComms packages...\n');

const packages = [
  { name: 'uv-crypto', dir: './packages/uv-crypto' },
  { name: 'uv-server', dir: './packages/uv-server' },
  { name: 'uv-client', dir: './packages/uv-client' }
];

let allGood = true;

packages.forEach(pkg => {
  console.log(`📦 Package: ${pkg.name}`);
  console.log(`📍 Directory: ${pkg.dir}`);
  
  try {
    const packageJsonPath = path.join(__dirname, '..', pkg.dir, 'package.json');
    const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
    
    console.log(`   Version: ${packageJson.version}`);
    console.log(`   Description: ${packageJson.description}`);
    
    // Check if test script exists
    if (packageJson.scripts && packageJson.scripts.test) {
      console.log(`   🧪 Test script: ✅ Available`);
    } else {
      console.log(`   🧪 Test script: ❌ Missing`);
      allGood = false;
    }
    
    // Count dependencies
    const depCount = Object.keys(packageJson.dependencies || {}).length;
    const devDepCount = Object.keys(packageJson.devDependencies || {}).length;
    console.log(`   📦 Dependencies: ${depCount} | Dev Dependencies: ${devDepCount}`);
    
  } catch (err) {
    console.error(`   ❌ Error reading package.json: ${err.message}`);
    allGood = false;
  }
  
  console.log('');
});

console.log('📋 Summary:');
console.log(`   All packages have test scripts: ${allGood ? '✅ Yes' : '❌ No'}`);

if (!allGood) {
  console.log('\n⚠️  Some packages are missing required configurations.');
  process.exit(1);
} else {
  console.log('\n✅ All packages are properly configured.');
  process.exit(0);
}