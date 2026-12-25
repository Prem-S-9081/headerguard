'use strict';
const {createRequire}=require('node:module');
const engine=createRequire(require('node:path').resolve('packages/engine/package.json'));
const eslint=createRequire(engine.resolve('eslint'));
const ajvRequire=createRequire(eslint.resolve('ajv'));
const roots={uri:require('node:path').dirname(ajvRequire.resolve('uri-js/package.json')),ajv:require('node:path').dirname(eslint.resolve('ajv/package.json'))};
const manifest={
  "uri": {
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
  },
  "ajv": {
    "dist/ajv.bundle.js": "0e1865efe2214950d39c061c3563dfc453d29f420655d2231acc387f5b7c97ed",
    "dist/ajv.min.js": "f2c92fdd5ff07023a528e90a79d6fe8506c6867ed7bf9fc3850395a12f09d11d",
    "dist/ajv.min.js.map": "1b0340ee5145f880fce9ac94df683dd3026d319775ed70f1e736a98a4de13fd0",
    "package.json": "be4fd09eb4658674ed5ffb9da2786d2056fd78429192a3619e0458f84fe0ca6b"
  }
};
for(const [kind,files] of Object.entries(manifest)) {
 const root=roots[kind];
 require('node:assert/strict').equal(require(root+'/package.json').version,kind==='uri'?'4.4.1':'6.15.0');
 for(const [file,expected] of Object.entries(files)) require('node:assert/strict').equal(require('node:crypto').createHash('sha256').update(require('node:fs').readFileSync(root+'/'+file)).digest('hex'),expected,kind+'/'+file);
}
const fs=require('fs'),vm=require('vm'),path=require('path'),assert=require('assert/strict');
async function load(root,kind){if(kind==='esnext'){const ctx=vm.createContext({});const cache=new Map();function get(p){if(cache.has(p))return cache.get(p);let m;if(p==='punycode'){m=new vm.SyntheticModule(['default'],function(){this.setExport('default',require('punycode'))},{context:ctx});}else{m=new vm.SourceTextModule(fs.readFileSync(p,'utf8'),{context:ctx,identifier:p});}cache.set(p,m);return m;}const m=get(roots.uri+'/dist/esnext/index.js');await m.link((s,r)=>get(s==='punycode'?s:path.resolve(path.dirname(r.identifier),s+'.js')));await m.evaluate();return m.namespace;}const src=fs.readFileSync(roots.ajv+'/dist/'+kind,'utf8');const re=/\}\s*,\s*\{\}\s*,\s*\[\]\s*\)\("ajv"\)/g;assert.equal([...src.matchAll(re)].length,1);const ctx={module:{exports:{}},exports:{}};vm.runInNewContext(src.replace(re,'},{},[])(45)'),ctx,{timeout:5000});return ctx.module.exports;}
(async()=>{for(const kind of ['commonjs','minified','esnext','ajv.bundle.js','ajv.min.js']){const U=kind==='commonjs'||kind==='minified'?require(roots.uri+'/dist/es5/uri.all'+(kind==='minified'?'.min':'')+'.js'):await load(null,kind);let n=0;function t(f){f();n++}for(const x of ['constructor','toString','valueOf','hasOwnProperty','isPrototypeOf','toLocaleString','propertyIsEnumerable','__defineGetter__','to','subject','body','x']){let u='mailto:?'+x;t(()=>U.normalize(u));t(()=>U.serialize(U.parse(u)));t(()=>assert.equal(U.equal(u,u),true));}for(const u of ['mailto:%80%40example.com','mailto:%F0%9F%98%80%40example.com','mailto:abc']){t(()=>U.normalize(u,{unicodeSupport:true}));t(()=>U.parse(u,{unicodeSupport:true}));t(()=>assert.equal(U.equal(u,u,{unicodeSupport:true}),true));}t(()=>assert.equal(U.equal('mailto:%80%40example.com','mailto:%80%40example.co@%80%40example.com'),false));t(()=>assert.equal(U.normalize('mailto:abc'),'mailto:abc'));t(()=>assert.equal(U.equal('http://a/%F0%9F%98%80%41','http://a/%F0%9F%98%80A'),true));t(()=>assert.equal(U.normalize('mailto:a@b.com?body=%F0%9F%98%80'),'mailto:a@b.com?body=%F0%9F%98%80'));t(()=>assert.equal(U.unescapeComponent('%80%41'),'%80A'));t(()=>assert.equal(U.normalize('http://a/%2F'),'http://a/%2F'));for(const c of ['\r','\n','\u2028','\u2029']){t(()=>assert.equal(U.equal('http://a/p#x'+c+'evil','http://a/p#x'),false));t(()=>assert.equal(U.resolveComponents({scheme:'http',host:'a',path:'/a'},{path:'/a/./'+c+'x'},{},true).path,'/a/'+c+'x'));}for(const x of ['%E0%80%AE','%E0%80%AF','%E0%41%AE','%ED%A0%80','%FF%80%AE','%E0%40%2E'])t(()=>assert.equal(U.parse('http://a/'+x).path,'/'+x));assert.equal(n,65);console.log(kind,n,'passed');}})().catch(e=>{console.error(e);process.exitCode=1});