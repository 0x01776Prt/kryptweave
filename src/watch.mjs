import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {project, protect} from './project.mjs';

// Periodic complete bounded scans, not a filesystem-event subscription. No writes.
// A pinned root identity is checked between scans; hostile concurrent writers are not sandboxed.
export async function watch(directory, {interval=3, cycles=0, stopOnFail=false, signal, emit=()=>{}}={}) {
  if(!Number.isInteger(interval)||interval<1||interval>3600||!Number.isInteger(cycles)||cycles<0||cycles>10000||typeof stopOnFail!=='boolean')throw Error('Invalid watch interval or cycle count.');
  const root=project(directory), initial=fs.lstatSync(root);
  function checkRoot(){const s=fs.lstatSync(root);if(!s.isDirectory()||fs.realpathSync(root)!==root||s.dev!==initial.dev||s.ino!==initial.ino)throw Error('Selected project root changed; restart watch explicitly.');}
  let cycle=0,last=1,previous;
  while(!signal?.aborted&&(cycles===0||cycle<cycles)){
    checkRoot();
    let event;
    try {
      const r=protect(root);
      event={gate:r.gate,status:r.gate?'pass':'fail',policy:r.policy,checks:r.checks,stats:r.report.stats,counts:r.report.counts,findings:r.report.findings};
    } catch {
      // Do not echo arbitrary filesystem paths, source, or exception details.
      event={gate:false,status:'error',message:'Policy or scan unavailable. Check project access and kryptweave.policy.json.'};
    }
    checkRoot();
    const fingerprint=createHash('sha256').update(JSON.stringify(event)).digest('hex');
    const changed=fingerprint!==previous;previous=fingerprint;
    last=event.status==='error'?1:event.gate?0:2;
    emit({schema:'kw-watch-v1',cycle:++cycle,time:new Date().toISOString(),changed,...event});
    if(stopOnFail&&last!==0||cycles!==0&&cycle>=cycles||signal?.aborted)break;
    try{await delay(interval*1000,undefined,{signal});}catch(e){if(e.name!=='AbortError')throw e;break;}
  }
  return {cycles:cycle,exitCode:last,stopped:!!signal?.aborted};
}
export function formatWatch(e){
  const header=`[${e.status.toUpperCase()}] Cycle ${e.cycle} | ${e.time} | ${e.changed?'changed':'unchanged'}`;
  if(e.status==='error')return `${header}\n  ${e.message}`;
  const c=e.counts,s=e.stats;
  const rows=[`${header} | Files ${s.files} | High ${c.high} | Medium ${c.medium} | Info ${c.info} | Incomplete ${s.truncated?'YES':'NO'}`];
  if(e.changed){rows.push(`  Scan ${e.checks.scanGate?'PASS':'FAIL'} | Coverage ${e.checks.coverageGate?'PASS':'FAIL'} | Runtime ${e.checks.runtimeGate?'PASS':'FAIL'}`);for(const f of e.findings.slice(0,20))rows.push(`  [${f.severity.toUpperCase()}] ${f.id} ${JSON.stringify(f.file)}:${f.line} — ${f.title}`);if(e.findings.length>20)rows.push(`  ${e.findings.length-20} additional findings; use audit --json.`);}
  return rows.join('\n');
}
export async function interruptibleWatch(directory,options={},readline){
  const controller=new AbortController(),stop=()=>controller.abort();
  process.on('SIGINT',stop);process.on('SIGTERM',stop);readline?.on('SIGINT',stop);
  try{return await watch(directory,{...options,signal:controller.signal});}
  finally{process.off('SIGINT',stop);process.off('SIGTERM',stop);readline?.off('SIGINT',stop);}
}
