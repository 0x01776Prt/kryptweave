// Synthetic example; do not execute or deploy before remediation.
import { Agent as HttpsAgent } from 'node:https';
const agent = new HttpsAgent({ rejectUnauthorized: false });
export { agent };
