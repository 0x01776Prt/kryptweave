import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {Readable} from 'node:stream';
import {createVaultFile,openVaultFile,rotateVaultFile,backupVaultFile} from '../src/index.mjs';
import {vaultStoreCommand} from '../src/vault-store-cli.mjs';
import {terminal} from '../src/terminal.mjs';
const options={tenant:'synthetic',password:'disposable synthetic passphrase'};
const posix={skip:process.platform==='win32'};
function dir(t){const d=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'kw-store-'));fs.chmodSync(d,0o700);t.after(()=>fs.rmSync(d,{recursive:true,force:true}));return d;}
const child=(d,name)=>path.join(d,name+'.kwv');
test('persistent vault reload, authenticated backup and rotation keep old ciphertext readable',posix,async t=>{
  const d=dir(t),a=child(d,'v1'),b=child(d,'v2'),c=child(d,'backup');
  const initial=await createVaultFile(a,options);assert.equal(initial.version,1);assert.equal(fs.statSync(a).mode&0o777,0o600);
  const original=fs.readFileSync(a);assert.match(original.toString(),/^kwv1\./);assert.ok(!original.includes(options.password));
  const first=await openVaultFile(a,options),record=first.encrypt('synthetic record',{context:'demo'});first.lock();
  const next=await rotateVaultFile(a,b,{...options,expectedVersion:1});assert.equal(next.version,2);assert.equal(next.keys[0].status,'decrypt-only');assert.notEqual(next.activeKid,initial.activeKid);assert.deepEqual(fs.readFileSync(a),original);
  const loaded=await openVaultFile(b,options);assert.equal(loaded.decrypt(record,{context:'demo'}).toString(),'synthetic record');const fresh=loaded.encrypt('new',{context:'demo'});loaded.lock();
  await backupVaultFile(b,c,options);assert.deepEqual(fs.readFileSync(c),fs.readFileSync(b));const restored=await openVaultFile(c,options);assert.equal(restored.decrypt(fresh,{context:'demo'}).toString(),'new');restored.lock();
  assert.deepEqual(fs.readdirSync(d).sort(),['backup.kwv','v1.kwv','v2.kwv']);
});
test('wrong password, tenant, expected version and modified ciphertext never publish destination',posix,async t=>{
  const d=dir(t),a=child(d,'v1'),b=child(d,'v2');await createVaultFile(a,options);
  await assert.rejects(rotateVaultFile(a,b,{...options,expectedVersion:2}),/expectedVersion/);
  await assert.rejects(backupVaultFile(a,b,{...options,password:'wrong synthetic password'}));
  await assert.rejects(openVaultFile(a,{...options,tenant:'other'}));
  const p=fs.readFileSync(a,'utf8').split('.');p[3]=(p[3][0]==='A'?'B':'A')+p[3].slice(1);fs.writeFileSync(a,p.join('.'));
  await assert.rejects(backupVaultFile(a,b,options));assert.equal(fs.existsSync(b),false);
});
test('existing files, linked paths, unsafe modes and oversized or nonregular inputs refused',posix,async t=>{
  const d=dir(t),a=child(d,'a'),b=child(d,'b');fs.writeFileSync(a,'untouched',{mode:0o600});
  await assert.rejects(createVaultFile(a,options),/exists/);assert.equal(fs.readFileSync(a,'utf8'),'untouched');
  fs.symlinkSync(a,b);await assert.rejects(openVaultFile(b,options));await assert.rejects(createVaultFile(b,options));fs.unlinkSync(b);
  fs.linkSync(a,b);await assert.rejects(openVaultFile(a,options),/Unsafe/);fs.unlinkSync(b);
  fs.chmodSync(a,0o644);await assert.rejects(openVaultFile(a,options),/Unsafe/);fs.chmodSync(a,0o600);
  fs.writeFileSync(a,Buffer.alloc(16385));await assert.rejects(openVaultFile(a,options),/Unsafe/);
  fs.mkdirSync(b,0o700);await assert.rejects(openVaultFile(b,options),/Unsafe/);fs.rmdirSync(b);
  fs.chmodSync(d,0o755);await assert.rejects(createVaultFile(b,options),/owner-only/);fs.chmodSync(d,0o700);
  await assert.rejects(createVaultFile('relative.kwv',options),/absolute/);
});
test('symlink directory and invalid passphrase leave no files',posix,async t=>{
  const d=dir(t),real=path.join(d,'real'),alias=path.join(d,'alias');fs.mkdirSync(real,0o700);fs.symlinkSync(real,alias);
  await assert.rejects(createVaultFile(child(alias,'v1'),options));await assert.rejects(createVaultFile(child(real,'v1'),{...options,password:'short'}));assert.deepEqual(fs.readdirSync(real),[]);
});
test('CLI stdin, metadata only, explicit rotation and argument rejection',posix,async t=>{
  const d=dir(t),a=child(d,'v1'),b=child(d,'v2'),base=['--tenant=synthetic','--password-stdin'];
  const run=(args,input=options.password+'\n')=>spawnSync(process.execPath,['bin/kryptweave.mjs','vault-store',...args],{input,encoding:'utf8',timeout:20000});
  const initial=run(['init',a,...base]);assert.equal(initial.status,0,initial.stderr);assert.equal(JSON.parse(initial.stdout).version,1);assert.ok(!initial.stdout.includes(options.password));
  assert.notEqual(run(['rotate',a,b,...base]).status,0);assert.equal(fs.existsSync(b),false);
  const rotated=run(['rotate',a,b,...base,'--expect-version=1']);assert.equal(rotated.status,0,rotated.stderr);assert.equal(JSON.parse(rotated.stdout).version,2);
  const status=run(['status',b,...base]);assert.equal(status.status,0,status.stderr);assert.equal(JSON.parse(status.stdout).version,2);
  assert.notEqual(run(['status',b,...base],'x'.repeat(1027)).status,0);
  assert.notEqual(run(['status',b,...base],options.password+'\nextra').status,0);
  assert.notEqual(run(['status',b,...base,'--password=secret']).status,0);
});
test('interactive stdin refused before reading; menu guide never asks for passphrase',async t=>{
  const input=Readable.from([]);input.isTTY=true;await assert.rejects(vaultStoreCommand(['status','/some/v.kwv','--tenant=demo','--password-stdin'],input),/non-interactive/);
  const answers=['30','0'],lines=[];await terminal('.', {ask:async()=>answers.shift(),print:s=>lines.push(s)});assert.match(lines.join('\n'),/Persistent vault storage guide/);assert.match(lines.join('\n'),/No passphrase is requested/);
});
