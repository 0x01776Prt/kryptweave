// Synthetic native Node Crypto demonstration, not an application integration or security audit.
import {createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
import {verifyContract,contractClaims} from './contract.mjs';
// Only classify errors from final() on a fresh, fully configured AES-GCM decipher.
// OpenSSL 4.1 reports PROV_R_BAD_DECRYPT; older providers may leave the error queue empty.
export function isDemoAuthRejection(error){
  return error instanceof Error && (error.code==='ERR_OSSL_BAD_DECRYPT' ||
    (error.code===undefined && error.message==='Unsupported state or unable to authenticate data'));
}
export function contractDemo(contract={schema:'kw-contract-v1',claims:contractClaims.slice(0,4)},{omitContext:broken=false}={}){
const aad=context=>Buffer.from(broken?'synthetic-fixed-context':context);
const adapter={
  seal(plaintext,{key,context}){
    const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv,{authTagLength:16});
    c.setAAD(aad(context));const body=Buffer.concat([c.update(plaintext),c.final()]);
    return Buffer.concat([iv,c.getAuthTag(),body]);
  },
  open(envelope,{key,context}){
    if(envelope.length<28)return null;
    const d=createDecipheriv('aes-256-gcm',key,envelope.subarray(0,12),{authTagLength:16});
    d.setAAD(aad(context));d.setAuthTag(envelope.subarray(12,28));const partial=d.update(envelope.subarray(28));
    try{
      let tail;
      try{tail=d.final();}catch(e){if(isDemoAuthRejection(e))return null;throw e;}
      try{return Buffer.concat([partial,tail]);}finally{tail.fill(0);}
    }finally{partial.fill(0);}
  }
};
  return {...verifyContract(contract,adapter),demo:broken?'intentionally_missing_context_binding':'native_node_crypto'};
}
