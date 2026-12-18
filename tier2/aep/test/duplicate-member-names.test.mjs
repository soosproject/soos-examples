// Run after `npm run build`: node test/duplicate-member-names.test.mjs
const at = (rel) => new URL('../' + rel, import.meta.url).href; // file:// URL, works on Windows
const { strictJsonParse } = await import(at('dist/deps/mjwt/strict-json.js'));
const { verifyMandate } = await import(at('dist/deps/mjwt/index.js'));
const { CompactSign, generateKeyPair } = await import('jose');
let pass = 0, failN = 0;
const check = (name, ok) => { console.log((ok ? 'PASS ' : 'FAIL ') + name); ok ? pass++ : failN++; };
const throws = (s) => { try { strictJsonParse(s); return false; } catch { return true; } };

// action-state-group/scitt-payload-binding @443bc1e vectors/jcs/fail/01-duplicate-member-name.json
const vec = { input_json: '{"a":1,"\\u0061":2}' };
check('Anton jcs-fail-01 rejected', throws(vec.input_json));
check('plain duplicate rejected', throws('{"a":1,"a":2}'));
check('nested duplicate rejected', throws('{"x":[{"b":1,"\\u0062":2}]}'));
check('surrogate-escaped duplicate rejected', throws('{"\\ud83d\\ude00":1,"😀":2}'));
check('same name in sibling objects OK', !throws('{"a":{"k":1},"b":{"k":2}}'));
check('value equal to a key OK', !throws('{"a":"a","b":["a","a"]}'));
check('escaped quote/backslash in key OK', JSON.stringify(strictJsonParse('{"a\\"b":1,"c\\\\":2}')) === '{"a\\"b":1,"c\\\\":2}');
check('invalid JSON still throws', throws('{"a":1,}'));

const { publicKey, privateKey } = await generateKeyPair('EdDSA');
const sign = async (raw) => new CompactSign(new TextEncoder().encode(raw)).setProtectedHeader({ alg: 'EdDSA' }).sign(privateKey);
const ctx = { gec_instance_id: 'gec-1', revoked_jtis: new Set() };
let r = await verifyMandate(await sign('{"aud":"gec-1","mandate_ceiling":100,"\\u006dandate_ceiling":1000000}'), publicKey, ctx);
check('MJWT duplicate claim -> MJWT_MALFORMED step 0', !r.ok && r.deny_code === 'MJWT_MALFORMED' && r.failed_step === 0);
r = await verifyMandate(await sign('{"aud":"other","\\u0061ud":"gec-1"}'), publicKey, ctx);
check('MJWT duplicate aud -> MJWT_MALFORMED (not a Step 1 pass)', !r.ok && r.deny_code === 'MJWT_MALFORMED');
const hdr = Buffer.from('{"alg":"EdDSA","\\u0061lg":"none"}').toString('base64url');
r = await verifyMandate(hdr + '.' + Buffer.from('{"aud":"gec-1"}').toString('base64url') + '.', publicKey, ctx);
check('MJWT duplicate header alg -> MJWT_MALFORMED', !r.ok && r.deny_code === 'MJWT_MALFORMED');
r = await verifyMandate(await sign('{"aud":"gec-1"}'), publicKey, ctx);
check('clean token gets past step 0', r.failed_step !== 0);
console.log(`\n${pass} passed, ${failN} failed`); process.exit(failN ? 1 : 0);
