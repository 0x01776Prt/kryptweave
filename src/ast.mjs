import ts from 'typescript';
import path from 'node:path';
import {rules} from './rules.mjs';
const ruleMap = new Map(rules.map(r=>[r.id,r]));
const keyName = /^(?:encryption[_-]?key|private[_-]?key|secret[_-]?key|aes[_-]?key)$/i;
const passwordName = /pass(?:word|wd)?/i;
const inventory = [['KW003',/^(?:aes-(?:128|192|256)-ecb|des-ede3|rc4)$/i],['KW005',/^(?:md5|sha-?1)$/i],['KW006',/^(?:RSA|RS256|RSA_PKCS1\w*)$/i],['KW007',/^(?:ECDSA|ECDH|X25519|Ed25519|ES256)$/i],['KW008',/^sha[-_]?256$/i],['KW011',/^(?:ML[-_]?KEM(?:[-_](?:512|768|1024))?|ML[-_]?DSA(?:[-_](?:44|65|87))?|X[-_]?Wing)$/i],['KW012',/^aes-(?:128|192|256)-gcm$/i],['KW013',/^sha3[-_](?:224|256|384|512)$/i],['KW014',/^(?:scrypt|argon2(?:id|i|d)?)$/i]];
// Only export canonical allowlisted identifiers, never arbitrary source values.
const algorithmNames = new Map([
  'RSA','ECDSA','ECDH','X25519','Ed25519','MD5','SHA-1','SHA-256',
  'SHA3-224','SHA3-256','SHA3-384','SHA3-512','RC4','DES-EDE3',
  'AES-128-ECB','AES-192-ECB','AES-256-ECB','AES-128-GCM','AES-192-GCM','AES-256-GCM',
  'ML-KEM','ML-KEM-512','ML-KEM-768','ML-KEM-1024','ML-DSA','ML-DSA-44','ML-DSA-65','ML-DSA-87',
  'X-Wing','scrypt','Argon2','Argon2id','Argon2i','Argon2d'
].map(n=>[n.toLowerCase().replaceAll('-',''),n]));
function canonicalAlgorithm(value){return algorithmNames.get(value.toLowerCase().replace(/[-_]/g,''));}
const literal = n=>n && (ts.isStringLiteral(n)||ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : undefined;
const name = n=>n && ts.isIdentifier(n) ? n.text : literal(n);
function member(n) {
  if (!n) return undefined;
  if (ts.isPropertyAccessExpression(n)) return n.name.text;
  if (ts.isElementAccessExpression(n)) return literal(n.argumentExpression);
}
const jsExt = new Set(['.js','.mjs','.cjs','.jsx','.ts','.tsx']);
export const isAstFile = file=>jsExt.has(path.extname(file).toLowerCase());
// Syntax-only parsing: no module resolution, no project execution, no type checker.
export function scanAst(content,file,limit=2000) {
  const sf=ts.createSourceFile(file,content,ts.ScriptTarget.Latest,true);
  if (sf.parseDiagnostics.length) return {findings:[],incomplete:true,parseError:true};
  const found=[], seen=new Map(), stack=[sf];
  const imported=new Map();
  for (const s of sf.statements) {
    if (ts.isImportDeclaration(s) && ['node:crypto','crypto'].includes(literal(s.moduleSpecifier))) {
      const c=s.importClause;
      const b=c?.namedBindings;
      if(b && ts.isNamedImports(b)) for(const e of b.elements) imported.set(e.name.text,e.propertyName?.text??e.name.text);
    }
    if(ts.isVariableStatement(s)) for(const d of s.declarationList.declarations) {
      const v=d.initializer;
      if(v && ts.isCallExpression(v) && name(v.expression)==='require' && ['node:crypto','crypto'].includes(literal(v.arguments[0]))) {
        if(ts.isObjectBindingPattern(d.name)) for(const e of d.name.elements) if(ts.isIdentifier(e.name)&&!e.dotDotDotToken) imported.set(e.name.text,name(e.propertyName)??e.name.text);
      }
    }
  }
  function callName(n) {
    if(ts.isIdentifier(n)) return imported.get(n.text)??n.text;
    const m=member(n);
    return m; // not proof of binding; custom objects may use identical method names
  }
  function emit(id,node,algorithm) {
    const pos=sf.getLineAndCharacterOfPosition(node.getStart(sf));
    const line=pos.line+1, column=pos.character+1;
    const dedup=`${id}:${line}`;
    if(seen.has(dedup)) {
      const f=seen.get(dedup);
      if(algorithm&&!f.algorithms?.includes(algorithm)) (f.algorithms??=[]).push(algorithm);
      return;
    }
    if(found.length>=limit) return;
    const {severity,title,guidance}=ruleMap.get(id);
    const finding={id,severity,file,line,column,title,guidance,confidence:'heuristic',analysis:'ast',...(algorithm?{algorithms:[algorithm]}:{})};
    found.push(finding);seen.set(dedup,finding);
  }
  let visited=0;
  while(stack.length) {
    if(++visited>250000 || found.length>=limit) return {findings:found,incomplete:true};
    const n=stack.pop();
    // Scan only syntactic constructs, not comments or arbitrary prose strings.
    let k,v;
    if(ts.isVariableDeclaration(n)||ts.isPropertyAssignment(n)) {k=name(n.name);v=n.initializer;}
    else if(ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.EqualsToken) {k=name(n.left)??member(n.left);v=n.right;}
    if(k && v) {
      const value=literal(v);
      if(keyName.test(k)&&value!==undefined&&value.length>=8) emit('KW001',n);
      if(/^(iv|nonce)$/i.test(k) && (typeof value==='string'&&/^[0-9a-f]{12,}$/i.test(value) || ts.isCallExpression(v)&&member(v.expression)==='alloc'&&name(v.expression.expression)==='Buffer'&&v.arguments[0]&&ts.isNumericLiteral(v.arguments[0])&&[12,16].includes(Number(v.arguments[0].text)))) emit('KW009',n);
      if(k==='rejectUnauthorized'&&v.kind===ts.SyntaxKind.FalseKeyword || k==='NODE_TLS_REJECT_UNAUTHORIZED'&&value==='0') emit('KW010',n);
    }
    if(ts.isCallExpression(n)) {
      const fn=callName(n.expression), arg=n.arguments[0];
      if(/^(?:scrypt(?:Sync)?|argon2(?:id|i|d)?)$/i.test(fn??'')) emit('KW014',n,canonicalAlgorithm(fn.replace(/Sync$/i,'')));
      if(member(n.expression)==='random'&&name(n.expression.expression)==='Math') emit('KW004',n);
      if(fn==='sha256') {
        emit('KW008',n,'SHA-256');
        if(arg&&passwordName.test(name(arg)??member(arg)??'')) emit('KW002',n);
      }
      if(fn==='update'&&arg&&passwordName.test(name(arg)??member(arg)??'')&&ts.isCallExpression(n.expression.expression)) {
        const inner=n.expression.expression;
        if(callName(inner.expression)==='createHash'&&/^sha-?256$/i.test(literal(inner.arguments[0])??'')) emit('KW002',n);
      }
      if(['createHash','createHmac','createCipher','createCipheriv','createDecipher','createDecipheriv','generateKeyPair','generateKeyPairSync','sign','verify','generateKey','encapsulate','decapsulate'].includes(fn)) {
        const val=literal(arg);
        if(val!==undefined) for(const [id,re] of inventory) if(re.test(val)) emit(id,arg,canonicalAlgorithm(val));
      }
    }
    // Algorithm identifiers in configuration/assignments, not prose.
    if(k&&v&&/^(?:algorithm|alg|protocol|cipher|digest|hash|curve|keyType|keyAlgorithm)$/i.test(k)) {
      const val=literal(v);
      if(val!==undefined) for(const [id,re] of inventory) if(re.test(val)) emit(id,v,canonicalAlgorithm(val));
    }
    const children=[]; ts.forEachChild(n,c=>{children.push(c);});
    for(let i=children.length-1;i>=0;i--) stack.push(children[i]);
  }
  return {findings:found,incomplete:false};
}
