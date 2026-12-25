const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const path=require('node:path');
const {createRequire}=require('node:module');
const engine=createRequire(path.resolve('packages/engine/package.json'));
const eslint=createRequire(engine.resolve('eslint'));
const root=path.dirname(eslint.resolve('ajv/package.json'));
for(const file of ['ajv.bundle.js','ajv.min.js']) {
const p=path.join(root,'dist',file);
const src=fs.readFileSync(p,'utf8'); const re=/\}\s*,\s*\{\}\s*,\s*\[\]\s*\)\("ajv"\)/g;
assert.equal([...src.matchAll(re)].length,1); const ctx={module:{exports:{}},exports:{}};vm.runInNewContext(src.replace(re,'},{},[])(45)'),ctx,{timeout:5000}); const U=ctx.module.exports;
for(const x of ['/foo/\u2028x','/foo/\u2029x','/foo/\rx','/a/./b/../c']) assert.equal(U.resolveComponents({scheme:'http',host:'example.com',path:'/a'},{path:x},{},true).path,x==='/a/./b/../c'?'/a/c':x);
for(const x of ['%E0%80%AE','%E0%80%AF','%E0%41%AE','%ED%A0%80','%FF%80%AE']) {const url='http://example.com/'+x;assert.equal(U.parse(url).path,'/'+x);assert.equal(U.normalize(url),url);}
for(const x of ['mailto:?to','mailto:?to&subject=hi','mailto:a@b.com?to']) {U.parse(x);U.normalize(x);U.resolve('http://example.com/base',x);U.equal(x,x);}
for(const [x,y] of [['%41','A'],['%C3%A9','é'],['%E2%82%AC','€']]) assert.equal(U.unescapeComponent(x),y);
console.log(file,'15/15');
const A=require(p);
for(const ref of ['child.json','./child.json','sub/../child.json','https://example.com/child.json','child.json#/definitions/value']) {for(const C of [A]) {const a=new C();a.addSchema({$id:'https://example.com/child.json',type:'string',definitions:{value:{type:'string'}}});const v=a.compile({$id:'https://example.com/root.json',$ref:ref});assert.equal(v('ok'),true);assert.equal(v(1),false);}} console.log(file,'5 reference cases passed against installed bundle');
}
// Independent review F-08: exercise actual AJV reference resolution.
for (const file of ['ajv.bundle.js','ajv.min.js']) {
  const A = require(path.join(root,'dist',file));
  const a = new A();
  a.addSchema({$id:'https://example.com/private/admin.json',type:'string'});
  const ref = '%E0%40%2E%E0%40%2E/private/admin.json';
  assert.throws(() => a.compile({$id:'https://example.com/public/root.json',$ref:ref}),
    e => e.missingRef === 'https://example.com/public/'+ref);
  const valid = a.compile({$id:'https://example.com/public/control.json',$ref:'../private/admin.json'});
  assert.equal(valid('ok'),true);
  assert.equal(valid(1),false);
  console.log(file,'malformed reference rejected; legitimate reference control passed');
}
