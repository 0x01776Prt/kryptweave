// Snapshot-based verification rehearsal. No OS sandbox; explicitly trusted adapters only.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {materializeTwinSnapshot,currentTwinSource,twinTreeDigest} from './evidence.mjs';
import {verifyApplication} from './veritas.mjs';
export function twinVerify(directory,{adapter,allowExec=false}={}){
  if(allowExec!==true)throw Error('TWIN requires --allow-exec for a reviewed synthetic adapter.');
  const scratch=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'kw-twin-')));
  try{
    const copy=path.join(scratch,'project');fs.mkdirSync(copy,{mode:0o700});
    const source=materializeTwinSnapshot(directory,adapter,copy),initial=twinTreeDigest(copy);
    if(initial!==source.treeSha256||JSON.stringify(currentTwinSource(directory,adapter))!==JSON.stringify(source))throw Error('Twin snapshot drift before execution.');
    const result=verifyApplication(copy,{adapter,allowExec:true});
    const sourceStable=JSON.stringify(currentTwinSource(directory,adapter))===JSON.stringify(source);
    let twinStable=false;try{twinStable=twinTreeDigest(copy)===initial;}catch{/* fail closed on unexpected artifact */}
    return {schema:'kw-twin-v1',scope:'git_visible_synthetic_project_copy',source,sourceStable,twinStable,checks:result.checks,execution:result.execution,gate:sourceStable&&twinStable&&result.gate,productionVerified:false,limitations:['not_an_os_sandbox','trusted_adapter_can_access_host','no_git_metadata_or_ignored_dependencies_copied','no_install_or_network_isolation','not_a_production_replica','source_snapshot_before_after_only']};
  }finally{fs.rmSync(scratch,{recursive:true,force:true});}
}
