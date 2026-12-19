import {writeManifest,signManifest,verifyArtifact} from '../src/release.mjs';
const [cmd,...a]=process.argv.slice(2);
try{
 let result;
 if(cmd==='manifest'&&a.length===2)result=writeManifest(...a);
 else if(cmd==='sign'&&a.length===3)result=signManifest(...a);
 else if(cmd==='verify'&&(a.length===2||a.length===4))result=verifyArtifact(a[0],a[1],a.length===4?{publicKey:a[2],signature:a[3]}:{});
 else throw Error('Usage: release-artifact.mjs manifest ARTIFACT NEW.json | sign MANIFEST PRIVATE.pem NEW.sig | verify ARTIFACT MANIFEST [TRUSTED-PUBLIC.pem SIGNATURE]');
 console.log(JSON.stringify(result,null,2));
}catch(e){console.error('Release artifact: '+e.message);process.exitCode=2;}
