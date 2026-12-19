// Opt-in runtime policy for trusted Node callers; not process-wide interception.
import {KeyObject} from 'node:crypto';
import {seal,open,hash,hashPassword,verifyPassword} from './index.mjs';
import {pqSeal,pqOpen,pqSign,pqVerify} from './pq.mjs';

const roles=Object.freeze({seal:'symmetric',open:'symmetric',pqSeal:'kemPublic',pqOpen:'kemPrivate',pqSign:'signPrivate',pqVerify:'signPublic',hash:null,hashPassword:null,verifyPassword:null});
export const firewallOperations=Object.freeze(Object.keys(roles));
function fields(value,expected){
  if(!value||Object.getPrototypeOf(value)!==Object.prototype)throw Error('Expected a plain firewall configuration object.');
  const keys=Reflect.ownKeys(value);
  if(keys.length!==expected.length||expected.some(k=>!Object.hasOwn(value,k))||keys.some(k=>typeof k!=='string'||!Object.hasOwn(Object.getOwnPropertyDescriptor(value,k),'value')))throw Error('Unexpected firewall configuration fields.');
}
function namespace(s,max){return typeof s==='string'&&s.length<=max&&/^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(s);}
export function validateFirewallPolicy(policy){
  fields(policy,['schema','allow','contextRoot']);
  const {schema,allow,contextRoot}=policy;
  if(schema!=='kw-firewall-v1'||!Array.isArray(allow)||allow.length>firewallOperations.length||!namespace(contextRoot,256))throw Error('Invalid firewall policy.');
  const copy=Array.from(allow);
  if(copy.some(op=>typeof op!=='string'||!Object.hasOwn(roles,op))||new Set(copy).size!==copy.length)throw Error('Invalid or duplicate firewall operation.');
  return Object.freeze({schema,allow:Object.freeze(copy),contextRoot});
}
function key(k,type,algorithm){
  if(!(k instanceof KeyObject)||k.type!==type||(type==='secret'?k.symmetricKeySize!==32:k.asymmetricKeyType!==algorithm))throw Error('Invalid firewall key binding for required role.');
  return k;
}
function pair(v,type){fields(v,['mlKem','x25519']);return Object.freeze({mlKem:key(v.mlKem,type,'ml-kem-768'),x25519:key(v.x25519,type,'x25519')});}
export function createCryptoFirewall(policy,bindings){
  const p=validateFirewallPolicy(policy),needed=[...new Set(p.allow.map(op=>roles[op]).filter(Boolean))];
  fields(bindings,needed);
  const bound=Object.create(null);
  for(const role of needed){const v=bindings[role];bound[role]=role==='symmetric'?key(v,'secret'):role==='kemPublic'?pair(v,'public'):role==='kemPrivate'?pair(v,'private'):role==='signPrivate'?key(v,'private','ml-dsa-65'):key(v,'public','ml-dsa-65');}
  function permit(op,context){
    if(!p.allow.includes(op))throw Error('KryptWeave firewall: operation denied.');
    if(roles[op]!==null&&(!namespace(context,1024)||(context!==p.contextRoot&&!context.startsWith(p.contextRoot+'/'))))throw Error('KryptWeave firewall: context denied.');
  }
  // Only fixed primitives and pre-bound keys; caller cannot supply a replacement key or algorithm.
  return Object.freeze({
    policy:p,
    seal(data,context){permit('seal',context);return seal(data,{key:bound.symmetric,context});},
    open(data,context){permit('open',context);return open(data,{key:bound.symmetric,context});},
    pqSeal(data,context){permit('pqSeal',context);return pqSeal(data,{publicKey:bound.kemPublic,context});},
    pqOpen(data,context){permit('pqOpen',context);return pqOpen(data,{privateKey:bound.kemPrivate,context});},
    pqSign(data,context){permit('pqSign',context);return pqSign(data,{privateKey:bound.signPrivate,context});},
    pqVerify(data,signature,context){permit('pqVerify',context);return pqVerify(data,signature,{publicKey:bound.signPublic,context});},
    hash(data){permit('hash');return hash(data);},
    async hashPassword(password){permit('hashPassword');return hashPassword(password);},
    async verifyPassword(password,record){permit('verifyPassword');return verifyPassword(password,record);}
  });
}
export function firewallPolicyCommand(args){
  if(args.length!==2||args.filter(a=>a.startsWith('--allow=')).length!==1||args.filter(a=>a.startsWith('--context-root=')).length!==1)throw Error('Usage: firewall-policy --allow=seal,open --context-root=tenant/demo');
  const allowed=args.find(a=>a.startsWith('--allow=')).slice(8);
  return validateFirewallPolicy({schema:'kw-firewall-v1',allow:allowed===''?[]:allowed.split(','),contextRoot:args.find(a=>a.startsWith('--context-root=')).slice(15)});
}
