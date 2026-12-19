// Intentionally unsafe, synthetic scanner fixture. Do not execute or deploy.
const encryptionKey = 'NOT_A_REAL_KEY_123456';
const digest = createHash('sha256').update(password);
const iv = Buffer.alloc(12);
const token = Math.random();
const tls = {rejectUnauthorized: false};
const protocol = 'RSA';
