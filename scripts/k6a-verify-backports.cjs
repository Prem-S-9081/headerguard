
'use strict';

const assert = require('node:assert/strict');
const { createRequire } = require('node:module');
const { readFileSync } = require('node:fs');
const { createHash } = require('node:crypto');
const path = require('node:path');

const engine = createRequire(
  path.resolve('packages/engine/package.json')
);

const eslint = createRequire(
  engine.resolve('eslint')
);

const ajv = createRequire(
  eslint.resolve('ajv')
);

const uriRoot = path.dirname(
  ajv.resolve('uri-js/package.json')
);

const ajvRoot = path.dirname(
  eslint.resolve('ajv/package.json')
);

function verify(root, files) {
  for (const [file, expected] of Object.entries(files)) {
    const actual = createHash('sha256')
      .update(readFileSync(path.join(root, file)))
      .digest('hex');

    assert.equal(actual, expected, file);
    console.log(`Integrity PASS: ${file}`);
  }
}

verify(uriRoot, {
  'dist/es5/uri.all.js':
    '6129f8f26d79df9142a5d2e6eefdd8f7342c93c22f140fa66c99ceaabc08d6aa',
  'dist/es5/uri.all.js.map':
    '35709c90fe8215c297ecdd3ac1e931723d3eb1f75f8d3ab2d47243b62d823b46',
  'dist/es5/uri.all.min.js':
    'a4f82195aa8f859b05da3e2cfb1e8374e1656104c7bc73f3643e2361106cfd06',
  'dist/es5/uri.all.min.js.map':
    'b0815d4fe236fba16ec1025136dda792ef9a3db612bd423a66bc64784cb04b7d',
  'dist/esnext/schemes/mailto.js':
    '53dfffee3ec386ac0a052ad975ffc6b255139e6b5f9e3c716e8609f92a147476',
  'dist/esnext/schemes/mailto.js.map':
    'dbe72ac24d3ead0ca334c7a41ccaa3352e2193bf3a5e1c7fc6dca2380b88f87a',
  'dist/esnext/uri.js':
    '8e1bf785f970c4fc478a16f2c54aabb31594bf8fc655f07a900cfbfa7545b090',
  'dist/esnext/uri.js.map':
    '0ee612ee5b298b4e2a68109d0e73f2499621605cbeb3377523e69d1133d60186'
});

verify(ajvRoot, {
  'dist/ajv.bundle.js':
    'ea48dd1b1914f65fb9c09260fb9778f3ad151f5db7aca7cff432a9aaee36cc04',
  'dist/ajv.min.js':
    '7c279cb020c655ce36b3fbc4da7eb0c91fb44787fa55405c893c32c9d1ae43c3',
  'dist/ajv.min.js.map':
    '21d44bb68e7a1059cb0a7204870338e8e2c5ed56a8f8a548801627f5623c2bb9'
});

function testUri(U) {
  let count = 0;

  for (const input of [
    '/foo/\u2028x',
    '/foo/\u2029x',
    '/foo/\rx',
    '/a/./b/../c'
  ]) {
    assert.equal(
      U.resolveComponents(
        { scheme: 'http', host: 'example.com', path: '/a' },
        { path: input },
        {},
        true
      ).path,
      input === '/a/./b/../c' ? '/a/c' : input
    );
    count++;
  }

  for (const input of [
    '%E0%80%AE',
    '%E0%80%AF',
    '%E0%41%AE',
    '%ED%A0%80',
    '%FF%80%AE'
  ]) {
    const url = 'http://example.com/' + input;
    assert.equal(U.parse(url).path, '/' + input);
    assert.equal(U.normalize(url), url);
    count++;
  }

  for (const input of [
    'mailto:?to',
    'mailto:?to&subject=hi',
    'mailto:a@b.com?to'
  ]) {
    U.parse(input);
    U.normalize(input);
    U.resolve('http://example.com/base', input);
    U.equal(input, input);
    count++;
  }

  for (const [input, expected] of [
    ['%41', 'A'],
    ['%C3%A9', 'é'],
    ['%E2%82%AC', '€']
  ]) {
    assert.equal(U.unescapeComponent(input), expected);
    count++;
  }

  assert.equal(count, 15);
  console.log(`URI.js: ${count}/15 regression groups passed`);
}

testUri(ajv('uri-js'));

testUri(require(
  path.join(uriRoot, 'dist/es5/uri.all.min.js')
));

for (const Ajv of [
  eslint('ajv'),
  require(path.join(ajvRoot, 'dist/ajv.bundle.js')),
  require(path.join(ajvRoot, 'dist/ajv.min.js'))
]) {
  const instance = new Ajv();
  const validate = instance.compile({
    type: 'object',
    required: ['value'],
    properties: {
      value: { type: 'string' }
    }
  });

  assert.equal(validate({ value: 'valid' }), true);
  assert.equal(validate({ value: 123 }), false);
  console.log('AJV validation smoke test passed');
}

console.log('Installed backport verification passed');
