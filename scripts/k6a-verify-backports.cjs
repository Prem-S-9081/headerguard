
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
  "dist/es5/uri.all.js": "600a363c071f80e9bd9606ed2c53890d816d9ffea9b20f0b70a874be50676c8f",
  "dist/es5/uri.all.js.map": "88e832ccd821f4dfd5108c5776375952df794ab3ef1923ebfb2ce3798c08bf6b",
  "dist/es5/uri.all.min.js": "66c21256c3f5cd2168151029708cd27901e210711e576dacca4f409b07c5c18b",
  "dist/es5/uri.all.min.js.map": "74085d304788bb179a4e09e423618ecd16ea3541378ed0078f5c1b50c26232b7",
  "dist/esnext/regexps-uri.js": "fd96b42084594fe8c14fa7ac1e39ac1a2d21a238ea3e2afb5823885fbc676876",
  "dist/esnext/schemes/mailto.js": "17143b2c3c28c5c4b8135ceb2b970058c7a6b53ad7070791fc4ad2e187399fa1",
  "dist/esnext/schemes/mailto.js.map": "2e14445e5fe2b5a9a102e550ec2124c8f9add069ddc18ff3aad383a282d918b9",
  "dist/esnext/uri.js": "62e0f749fbf2eabbb7e58359a7ab93b3a2f0d958d42a5cac2d9377f471b85bbc",
  "dist/esnext/uri.js.map": "f11c44eb55d842f78b592090650e7c0d12b7cf55143a4ebb187171997b4adaf4",
  "package.json": "13f6722afc3b74de0487b56d3087df1954a156e93f341aebb6ca9c1471891d6b"
});
verify(ajvRoot, {
  "dist/ajv.bundle.js": "0e1865efe2214950d39c061c3563dfc453d29f420655d2231acc387f5b7c97ed",
  "dist/ajv.min.js": "f2c92fdd5ff07023a528e90a79d6fe8506c6867ed7bf9fc3850395a12f09d11d",
  "dist/ajv.min.js.map": "1b0340ee5145f880fce9ac94df683dd3026d319775ed70f1e736a98a4de13fd0",
  "package.json": "be4fd09eb4658674ed5ffb9da2786d2056fd78429192a3619e0458f84fe0ca6b"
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
