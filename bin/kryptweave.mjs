#!/usr/bin/env node
import { preview, apply, rollback } from '../src/autofix.mjs';
import { audit, plan, gate } from '../src/audit.mjs';
const [cmd,...args] = process.argv.slice(2);
const help = 'KryptWeave 0.30.0 (experimental)\n  audit [directory] [--json] [--fail-on=high|medium|info|none]\n  fix [directory] --dry-run [--file=relative.js]\n  fix [directory] --apply --file=relative.js --expect=PREVIEW_ID\n  rollback [directory] --file=relative.js --expect=PREVIEW_ID\n  verify [directory] [--json] [--fail-on=high|medium|info|none]\n  mcp [directory]\n  pq-status\n  menu [directory]\n  doctor\n  lab symmetric|password|pq|vault|bench\n  review [directory] [--output=NEW.json]\n  mcp-config [directory]\n  init [directory] [--profile=standard|strict|pq] [--apply]\n  policy [directory]\n  protect [directory] [--watch] [--interval=3] [--cycles=10] [--stop-on-fail] [--json]\n  watch [directory] [--interval=3] [--cycles=10] [--stop-on-fail] [--json]\n  compare [--json]\n  ai [directory]\n  check [directory] [--json]\n  contract [directory] [--init [--apply]]\n  contract-demo [directory] [--omit-context]\n  evidence run DIRECTORY --adapter=RELATIVE.mjs --allow-exec --output=NEW.json\n  evidence compare BASE.json CURRENT.json\n  evidence inspect REPORT.json\n  evidence status DIRECTORY REPORT.json\n  veritas DIRECTORY --adapter=RELATIVE.mjs --allow-exec\n  veritas-demo [--defect=context|plaintext|tenant|rotation|backup|volatile]\n  immune demo [--only=VARIANT]\n  immune DIRECTORY --adapter=RELATIVE.mjs --allow-exec [--only=VARIANT]\n  spectre-demo [--repeat]\n  atlas DIRECTORY [--runtime=REPORT.json]\n  twin DIRECTORY --adapter=RELATIVE.mjs --allow-exec\n  evolve plan DIRECTORY | evolve demo\n  sovereign review DIRECTORY | sovereign gate DIRECTORY BASE.json CURRENT.json | sovereign demo\n  agent-setup [directory]\n  install-global [--apply]\n  uninstall [--apply]\n  ci [directory]\n  integrate [directory] [--stack=auto|node|python|both] [--apply --expect=PREVIEW_ID]\n  sentinel [directory] [--base=FULL_COMMIT_ID] [--format=text|json|sarif] [--output=NEW_FILE]\n  autopilot [directory] [--stack=auto|node|python|both] [--profile=standard|strict|pq] [--json] [--stage=policy|integration --expect=PREVIEW_ID]\n  inventory [directory] [--output=NEW.json]\n  quantum [directory] [--json] [--output=NEW.json]\n  cbom [directory] [--output=NEW.json]\n  vault-store init|status FILE --tenant=ID --password-stdin\n  vault-store backup SOURCE DEST --tenant=ID --password-stdin\n  vault-store rotate SOURCE DEST --tenant=ID --expect-version=N --password-stdin\n  firewall-policy --allow=seal,open --context-root=tenant/demo\n  release-verify ARTIFACT MANIFEST [TRUSTED-PUBLIC.pem SIGNATURE]\n  --version';
try {
  if (!cmd && process.stdin.isTTY && process.stdout.isTTY) { const {terminal}=await import('../src/terminal.mjs'); await terminal(); }
  else if (!cmd || ['--help','-h','help'].includes(cmd)) console.log(help);
  else if (cmd==='--version') console.log('0.30.0');
  else if (cmd==='firewall-policy') {const {firewallPolicyCommand}=await import('../src/firewall.mjs');console.log(JSON.stringify(firewallPolicyCommand(args),null,2));}
  else if (['menu','doctor','lab','review','mcp-config'].includes(cmd)) {
    const t=await import('../src/terminal.mjs');
    if(cmd==='doctor'){if(args.length)throw Error('invalid arguments');console.log(JSON.stringify(t.doctor(),null,2));}
    else if(cmd==='lab'){if(args.length!==1||!['symmetric','password','pq','vault','bench'].includes(args[0]))throw Error('invalid lab');const {lab}=await import('../src/lab.mjs');const result=await lab(args[0]);console.log(JSON.stringify(result,null,2));if(result.available===false)process.exitCode=2;}
    else if(cmd==='review'){
      const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
      if(dirs.length>1||flags.length>1||flags.some(a=>!/^--output=.+$/.test(a)))throw Error('invalid review arguments');
      const result=t.review(dirs[0]??'.');if(flags.length)t.writeReport(flags[0].slice(9),result);console.log(JSON.stringify(result,null,2));if(!result.gate)process.exitCode=2;
    } else {if(args.length>1||args.some(a=>a.startsWith('-')))throw Error('invalid arguments');if(cmd==='menu')await t.terminal(args[0]??'.');else console.log(JSON.stringify(t.mcpConfig(args[0]??'.'),null,2));}
  }
  else if(cmd==='watch'||cmd==='protect'&&args.includes('--watch')) {
    const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
    if(dirs.length>1||flags.some(a=>!(['--json','--stop-on-fail'].includes(a)||cmd==='protect'&&a==='--watch'||/^--(interval|cycles)=[1-9][0-9]{0,4}$/.test(a)))||new Set(flags.map(a=>a.split('=')[0])).size!==flags.length)throw Error('invalid watch arguments; see --help');
    const {interruptibleWatch,formatWatch}=await import('../src/watch.mjs');
    const result=await interruptibleWatch(dirs[0]??'.',{interval:Number(flags.find(a=>a.startsWith('--interval='))?.slice(11)??3),cycles:Number(flags.find(a=>a.startsWith('--cycles='))?.slice(9)??0),stopOnFail:flags.includes('--stop-on-fail'),emit:e=>console.log(flags.includes('--json')?JSON.stringify(e):formatWatch(e))});
    process.exitCode=result.stopped?130:result.exitCode;
  }
  else if(cmd==='sentinel'||cmd==='inventory') {
    const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
    const allowed=a=>/^--output=.+$/.test(a)||cmd==='sentinel'&&(/^--base=([a-f0-9]{40}|[a-f0-9]{64})$/.test(a)||/^--format=(text|json|sarif)$/.test(a));
    if(dirs.length>1||flags.some(a=>!allowed(a))||new Set(flags.map(a=>a.split('=')[0])).size!==flags.length)throw Error('invalid sentinel/inventory arguments; see --help');
    const {sentinel,cryptoInventory,toSarif,formatSentinel,writeSentinelReport}=await import('../src/sentinel.mjs');
    const dir=dirs[0]??'.',output=flags.find(a=>a.startsWith('--output='))?.slice(9);
    if(cmd==='inventory'){
      const result=cryptoInventory(dir);if(output)writeSentinelReport(output,result);console.log(JSON.stringify(result,null,2));if(!result.completeWithinScanLimits)process.exitCode=2;
    }else{
      const result=sentinel(dir,{base:flags.find(a=>a.startsWith('--base='))?.slice(7)}),format=flags.find(a=>a.startsWith('--format='))?.slice(9)??'text';
      const data=format==='sarif'?toSarif(result):result;
      if(output)writeSentinelReport(output,data);
      console.log(format==='text'?formatSentinel(result):JSON.stringify(data,null,2));if(!result.gate)process.exitCode=2;
    }
  }
  else if(cmd==='vault-store'){const {vaultStoreCommand}=await import('../src/vault-store-cli.mjs');console.log(JSON.stringify(await vaultStoreCommand(args),null,2));}
  else if(cmd==='quantum'||cmd==='cbom') {
    const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
    if(dirs.length>1||flags.some(a=>!(cmd==='quantum'&&a==='--json'||/^--output=.+$/.test(a)))||new Set(flags.map(a=>a.split('=')[0])).size!==flags.length)throw Error('invalid quantum/cbom arguments');
    const {quantumPlan,cryptoBom,formatQuantum}=await import('../src/quantum.mjs');
    const {writeSentinelReport}=await import('../src/sentinel.mjs');
    const plan=quantumPlan(dirs[0]??'.'),result=cmd==='cbom'?cryptoBom(plan):plan;
    const output=flags.find(a=>a.startsWith('--output='))?.slice(9);if(output)writeSentinelReport(output,result);
    console.log(cmd==='quantum'&&!flags.includes('--json')?formatQuantum(plan):JSON.stringify(result,null,2));
    if(plan.coverage!=='bounded-scan-complete')process.exitCode=2;
  }
  else if(cmd==='compare') {
    if(args.length>1||args.some(a=>a!=='--json'))throw Error('invalid compare arguments');
    const {compare,formatCompare}=await import('../src/compare.mjs');const result=compare();console.log(args.includes('--json')?JSON.stringify(result,null,2):formatCompare(result));
  }
  else if(['install-global','uninstall'].includes(cmd)) {
    if(args.length>1||args.some(a=>a!=='--apply'))throw Error('invalid launcher arguments');
    const {launcher}=await import('../src/launcher.mjs');console.log(JSON.stringify(launcher(cmd==='install-global'?'install':'uninstall',{apply:args.includes('--apply')}),null,2));
  }
  else if(cmd==='autopilot') {
    const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
    if(dirs.length>1||flags.some(a=>!(a==='--json'||/^--stack=(auto|node|python|both)$/.test(a)||/^--profile=(standard|strict|pq)$/.test(a)||/^--stage=(policy|integration)$/.test(a)||/^--expect=[a-f0-9]{64}$/.test(a)))||new Set(flags.map(a=>a.split('=')[0])).size!==flags.length)throw Error('invalid Autopilot arguments');
    const {autopilot,formatAutopilot}=await import('../src/autopilot.mjs');
    const val=k=>flags.find(a=>a.startsWith('--'+k+'='))?.slice(k.length+3);
    const result=autopilot(dirs[0]??'.',{stack:val('stack'),profile:val('profile'),stage:val('stage'),expect:val('expect')});
    console.log(flags.includes('--json')||result.stage?JSON.stringify(result,null,2):formatAutopilot(result));
  }
  else if(cmd==='integrate') {
    const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
    if(dirs.length>1||flags.some(a=>!(a==='--apply'||/^--stack=(auto|node|python|both)$/.test(a)||/^--expect=[a-f0-9]{64}$/.test(a)))||new Set(flags.map(a=>a.split('=')[0])).size!==flags.length)throw Error('invalid integration arguments');
    const {integration}=await import('../src/integration.mjs');
    console.log(JSON.stringify(integration(dirs[0]??'.',{stack:flags.find(a=>a.startsWith('--stack='))?.slice(8)??'auto',apply:flags.includes('--apply'),expect:flags.find(a=>a.startsWith('--expect='))?.slice(9)}),null,2));
  }
  else if(['immune','spectre-demo','atlas','twin','evolve','sovereign'].includes(cmd)) {
    let result, gateRequired=true;
    const [action,...rest]=args;
    function adapterOptions(tokens,allowOnly=false){
      const flags=tokens.filter(a=>a.startsWith('-')),dirs=tokens.filter(a=>!a.startsWith('-'));
      if(dirs.length!==1||!flags.includes('--allow-exec')||flags.filter(a=>/^--adapter=.+$/.test(a)).length!==1||flags.some(a=>!(a==='--allow-exec'||/^--adapter=.+$/.test(a)||allowOnly&&/^--only=.+$/.test(a)))||new Set(flags.map(a=>a.split('=')[0])).size!==flags.length)throw Error('Specify DIRECTORY --adapter=RELATIVE.mjs --allow-exec.');
      return {directory:dirs[0],adapter:flags.find(a=>a.startsWith('--adapter=')).slice(10),allowExec:true,only:flags.find(a=>a.startsWith('--only='))?.slice(7)};
    }
    if(cmd==='immune'){
      const {immuneCampaign}=await import('../src/immune.mjs');
      if(action==='demo'){if(rest.length>1||rest.some(a=>!/^--only=.+$/.test(a)))throw Error('Invalid immune demo arguments.');result=immuneCampaign({only:rest[0]?.slice(7)});}
      else result=immuneCampaign(adapterOptions(args,true));
    }else if(cmd==='spectre-demo'){
      if(args.length>1||args.some(a=>a!=='--repeat'))throw Error('Invalid Spectre arguments.');
      const {spectreDemo}=await import('../src/spectre.mjs');result=spectreDemo({repeat:args.length===1});
    }else if(cmd==='atlas'){
      if(!action||action.startsWith('-')||rest.length>1||rest.some(a=>!/^--runtime=.+$/.test(a)))throw Error('Atlas requires DIRECTORY [--runtime=REPORT.json].');
      const {cryptoAtlas}=await import('../src/atlas.mjs');result=cryptoAtlas(action,{runtimeFile:rest[0]?.slice(10)});gateRequired=false;
    }else if(cmd==='twin'){
      const {twinVerify}=await import('../src/twin.mjs');const {directory,...options}=adapterOptions(args);result=twinVerify(directory,options);
    }else if(cmd==='evolve'){
      const {evolvePlan,evolveDemo}=await import('../src/evolve.mjs');
      if(action==='demo'&&!rest.length)result=evolveDemo();else if(action==='plan'&&rest.length===1&&!rest[0].startsWith('-')){result=evolvePlan(rest[0]);gateRequired=false;}else throw Error('Invalid Evolve arguments.');
    }else{
      const {sovereignReview,sovereignGate,sovereignDemo}=await import('../src/sovereign.mjs');
      if(action==='demo'&&!rest.length)result=sovereignDemo();else if(action==='review'&&rest.length===1&&!rest[0].startsWith('-')){result=sovereignReview(rest[0]);gateRequired=false;}else if(action==='gate'&&rest.length===3&&!rest.some(a=>a.startsWith('-')))result=sovereignGate(...rest);else throw Error('Invalid Sovereign arguments.');
    }
    console.log(JSON.stringify(result,null,2));if(gateRequired&&!result.gate)process.exitCode=2;
  }
  else if(cmd==='evidence') {
    const {captureEvidence,compareEvidence,inspectEvidence,evidenceStatus}=await import('../src/evidence.mjs');
    const [action,...rest]=args;let result;
    if(action==='run'){
      const dirs=rest.filter(a=>!a.startsWith('-')),flags=rest.filter(a=>a.startsWith('-'));
      if(dirs.length!==1||flags.length!==3||!flags.includes('--allow-exec')||flags.filter(a=>a.startsWith('--adapter=')).length!==1||flags.filter(a=>a.startsWith('--output=')).length!==1)throw Error('evidence run requires DIRECTORY --adapter=RELATIVE.mjs --allow-exec --output=NEW.json');
      result=captureEvidence(dirs[0],{adapter:flags.find(a=>a.startsWith('--adapter=')).slice(10),allowExec:true,output:flags.find(a=>a.startsWith('--output=')).slice(9)});
    }else if(action==='compare'&&rest.length===2)result=compareEvidence(...rest);
    else if(action==='inspect'&&rest.length===1)result=inspectEvidence(rest[0]);
    else if(action==='status'&&rest.length===2)result=evidenceStatus(...rest);
    else throw Error('invalid evidence arguments; see --help');
    console.log(JSON.stringify(result,null,2));if(!(result.body??result).gate)process.exitCode=2;
  }
  else if(cmd==='veritas'||cmd==='veritas-demo') {
    const {verifyApplication,veritasDemo}=await import('../src/veritas.mjs');let result;
    if(cmd==='veritas-demo'){
      if(args.length>1||args.some(a=>!a.startsWith('--defect=')))throw Error('invalid veritas-demo arguments');
      result=veritasDemo({defect:args[0]?.slice(9)??'none'});
    }else{
      const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
      if(dirs.length!==1||flags.length!==2||!flags.includes('--allow-exec')||flags.filter(a=>a.startsWith('--adapter=')).length!==1)throw Error('veritas requires DIRECTORY --adapter=RELATIVE.mjs --allow-exec');
      result=verifyApplication(dirs[0],{adapter:flags.find(a=>a.startsWith('--adapter=')).slice(10),allowExec:true});
    }
    console.log(JSON.stringify(result,null,2));if(!result.gate)process.exitCode=2;
  }
  else if(cmd==='contract'||cmd==='contract-demo') {
    const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
    const allowed=cmd==='contract'?['--init','--apply']:['--omit-context'];
    if(dirs.length>1||new Set(flags).size!==flags.length||flags.some(a=>!allowed.includes(a))||flags.includes('--apply')&&!flags.includes('--init'))throw Error('invalid contract arguments');
    const {contractStatus,initContract,readContract}=await import('../src/contract.mjs');
    let result;
    if(cmd==='contract-demo'){
      const {contractDemo}=await import('../src/contract-demo.mjs');
      result=contractDemo(dirs.length?readContract(dirs[0]):undefined,{omitContext:flags.includes('--omit-context')});
      if(!result.gate)process.exitCode=2;
    }else if(flags.includes('--init'))result=initContract(dirs[0]??'.',{apply:flags.includes('--apply')});
    else {result=contractStatus(dirs[0]??'.');process.exitCode=result.state==='invalid'?1:2;}
    console.log(JSON.stringify(result,null,2));
  }
  else if(cmd==='check'||cmd==='agent-setup') {
    const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
    if(dirs.length>1||flags.length>1||flags.some(a=>cmd!=='check'||a!=='--json'))throw Error('invalid check/agent-setup arguments');
    const {securityCheck,formatSecurityCheck,agentSetup}=await import('../src/agent-ready.mjs');
    const result=cmd==='check'?securityCheck(dirs[0]??'.'):agentSetup(dirs[0]??'.');
    console.log(cmd==='check'&&!flags.includes('--json')?formatSecurityCheck(result):JSON.stringify(result,null,2));
    if(cmd==='check'&&result.status!=='POLICY_GATE_PASSED')process.exitCode=2;
  }
  else if(cmd==='ai') {
    if(args.length>1||args.some(a=>a.startsWith('-')))throw Error('invalid AI arguments');
    const {aiConfig}=await import('../src/ai.mjs');console.log(JSON.stringify(aiConfig(args[0]??'.'),null,2));
  }
  else if (['init','policy','protect','ci'].includes(cmd)) {
    const p=await import('../src/project.mjs');
    const dirs=args.filter(a=>!a.startsWith('-')),flags=args.filter(a=>a.startsWith('-'));
    if(dirs.length>1||flags.some(a=>cmd!=='init'||!(a==='--apply'||/^--profile=(standard|strict|pq)$/.test(a)))||new Set(flags.map(a=>a.split('=')[0])).size!==flags.length)throw Error('invalid arguments; see --help');
    const dir=dirs[0]??'.';
    const result=cmd==='init'?p.initProject(dir,{profile:flags.find(a=>a.startsWith('--profile='))?.slice(10)??'standard',apply:flags.includes('--apply')}):cmd==='policy'?p.readPolicy(dir):cmd==='ci'?p.ciConfig(dir):p.protect(dir);
    console.log(JSON.stringify(result,null,2));if(cmd==='protect'&&!result.gate)process.exitCode=2;
  }
  else if(cmd==='release-verify'){if(![2,4].includes(args.length))throw Error('release-verify requires artifact and manifest, plus optional trusted public key and signature');const {verifyArtifact}=await import('../src/release.mjs');console.log(JSON.stringify(verifyArtifact(args[0],args[1],args.length===4?{publicKey:args[2],signature:args[3]}:{}),null,2));}
  else if (cmd==='pq-status') {
    if(args.length) throw Error('invalid arguments; see --help');
    const {pqStatus}=await import('../src/pq.mjs'); const status=pqStatus();
    console.log(JSON.stringify(status,null,2)); if(!status.available) process.exitCode=2;
  }
  else if (['audit','verify','fix','rollback','mcp'].includes(cmd)) {
    const dirs=args.filter(a=>!a.startsWith('-'));
    const flags=args.filter(a=>a.startsWith('-'));
    const scanning=cmd==='audit'||cmd==='verify';
    const allowed = scanning ? a=>a==='--json'||/^--fail-on=(high|medium|info|none)$/.test(a) : cmd==='fix'||cmd==='rollback' ? a=>/^--file=.+$/.test(a)||/^--expect=[a-f0-9]{64}$/.test(a)||cmd==='fix'&&['--dry-run','--apply'].includes(a) : ()=>false;
    const invalid=()=>{throw Error('invalid arguments; see --help');};
    if(dirs.length>1||flags.some(a=>!allowed(a))||new Set(flags.map(a=>a.split('=')[0])).size!==flags.length) invalid();
    const dir=dirs[0]??'.', file=flags.find(a=>a.startsWith('--file='))?.slice(7), expect=flags.find(a=>a.startsWith('--expect='))?.slice(9);
    if(cmd==='fix') {
      const dry=flags.includes('--dry-run'), write=flags.includes('--apply');
      if(dry===write||dry&&expect||write&&(!file||!expect)) invalid();
      console.log(JSON.stringify(dry?(file?preview(dir,file):plan(audit(dir))):apply(dir,file,expect),null,2));
    } else if(cmd==='rollback') {
      if(!file||!expect) invalid();
      console.log(JSON.stringify(rollback(dir,file,expect),null,2));
    } else if (cmd==='mcp') { const {serve}=await import('../src/mcp.mjs'); serve(dir); }
    else {
      const report=audit(dir);

        if (flags.includes('--json')) console.log(JSON.stringify(report,null,2));
        else {
          console.log(`KRYPTWEAVE / CRYPTO AUDIT\nFiles: ${report.stats.files} | High: ${report.counts.high} | Medium: ${report.counts.medium} | Info: ${report.counts.info} | Skipped: ${report.stats.skipped}`);
          for (const f of report.findings) console.log(`[${f.severity.toUpperCase()}] ${f.id} ${JSON.stringify(f.file)}:${f.line} — ${f.title}`);
          console.log(`Finding path hints: source ${report.scopeCounts.source} | test ${report.scopeCounts.test} | example ${report.scopeCounts.example} (all included in gate)`);
          console.log(`Analysis: AST ${report.stats.astFiles} | Line ${report.stats.heuristicFiles} | Parse errors ${report.stats.parseErrors} | Frameworks: ${report.project.frameworks.join(', ')||'unknown'}`);
          console.log('Heuristic findings, not verified vulnerabilities. No files changed.'+(report.stats.truncated?' Scan incomplete.':''));
        }
        const threshold=flags.find(a=>a.startsWith('--fail-on='))?.split('=')[1]??(cmd==='verify'?'high':'none');
        if (!gate(report,threshold)) process.exitCode=2;
    }
  } else throw Error('unknown command; see --help');
} catch (e) { console.error('KryptWeave: '+(e?.code==='ENOENT'?'project directory not found; use a real directory or .':e?.code==='EACCES'||e?.code==='EPERM'?'permission denied; check directory access':e?.code?'filesystem operation failed':e.message)); process.exitCode=1; }
