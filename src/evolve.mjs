// Review-only migration plan and native synthetic signature-transition rehearsal.
import {generateKeyPairSync,sign,verify,constants,randomBytes} from 'node:crypto';
import {quantumPlan} from './quantum.mjs';
export function evolvePlan(directory){
  const source=quantumPlan(directory);
  return {schema:'kw-evolve-plan-v1',scope:'read_only_source_review',coverage:source.coverage,actions:source.actions.map(a=>({ruleId:a.ruleId,family:a.family,review:a.review,matches:a.matches,locations:a.locations,requiredEvidence:['confirmed_protocol_and_purpose','provider_and_peer_compatibility','versioned_wire_format','historical_read_or_verify','recovery_and_rollback','reviewed_test_contract'],decision:'UNVERIFIED'})),gate:false,productionVerified:false,note:'No protocol substitution inferred; requires owner-reviewed migration and tests. No writes or deployment.'};
}
export function evolveDemo(){
  const rsa=generateKeyPairSync('rsa',{modulusLength:2048,publicExponent:65537});
  let pq;try{pq=generateKeyPairSync('ml-dsa-65');}catch(e){if(!['ERR_OSSL_EVP_UNSUPPORTED','ERR_INVALID_ARG_VALUE','ERR_CRYPTO_UNSUPPORTED_OPERATION','ERR_OSSL_UNSUPPORTED'].includes(e.code))throw e;return {schema:'kw-evolve-rehearsal-v1',scope:'synthetic_signature_transition',status:'UNVERIFIED',reason:'native_ml_dsa_unavailable',checks:[],gate:false,productionVerified:false};}
  const msg=randomBytes(32),changed=Buffer.from(msg);changed[0]^=1;
  const frame=(v,m)=>Buffer.concat([Buffer.from('kryptweave/evolve/demo/'+v+'\0'),m]);
  const opts=key=>({key,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32});
  const old={version:1,signature:sign('sha256',frame(1,msg),opts(rsa.privateKey))};
  const current={version:2,signature:sign(null,frame(2,msg),pq.privateKey)};
  function verifyRecord(record,m,{legacy=true}={}){
    if(record.version===1&&legacy&&record.signature.length===256)return verify('sha256',frame(1,m),opts(rsa.publicKey),record.signature);
    if(record.version===2&&record.signature.length===3309)return verify(null,frame(2,m),pq.publicKey,record.signature);
    return false; // No algorithm fallback.
  }
  const checks=[['historical_signature_verifies',verifyRecord(old,msg)],['new_signature_verifies',verifyRecord(current,msg)],['modified_new_message_rejected',!verifyRecord(current,changed)],['modified_old_message_rejected',!verifyRecord(old,changed)],['legacy_disabled_policy_rejects',!verifyRecord(old,msg,{legacy:false})],['unknown_version_rejected',!verifyRecord({...current,version:3},msg)],['wrong_version_rejected',!verifyRecord({...old,version:2},msg)],['old_signature_not_new_format',current.signature.length===3309&&old.signature.length===256]].map(([id,ok])=>({id,status:ok?'VERIFIED':'FAILED'}));
  return {schema:'kw-evolve-rehearsal-v1',scope:'synthetic_signature_transition',status:checks.every(c=>c.status==='VERIFIED')?'VERIFIED':'FAILED',checks,signatureBytes:{legacy:old.signature.length,current:current.signature.length},gate:checks.every(c=>c.status==='VERIFIED'),productionVerified:false,note:'Ephemeral RSA-PSS to ML-DSA-65 version-routing rehearsal, not an interoperable protocol, PQ readiness assessment or automatic migration.'};
}
