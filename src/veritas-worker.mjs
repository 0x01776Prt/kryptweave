// Internal one-shot worker. Only invoked for an explicitly approved, trusted test adapter.
import {pathToFileURL} from 'node:url';
try {
  const chunks=[]; let size=0;
  for await(const chunk of process.stdin){size+=chunk.length;if(size>256*1024)throw Error('request too large');chunks.push(chunk);}
  const request=JSON.parse(Buffer.concat(chunks).toString('utf8'));
  const {handle}=await import(pathToFileURL(process.argv[2]).href);
  if(typeof handle!=='function')throw Error('adapter handle required');
  const value=await handle(request);
  if(value===undefined)throw Error('missing result');
  process.stdout.write(JSON.stringify({value})+'\n');
}catch{process.exitCode=1;}
