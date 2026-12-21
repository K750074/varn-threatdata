/**
 * Värn – viestintarkistuksen etäsääntöjen tarkistus (data/sms-rules.json).
 *
 * Samat rajat kuin sovelluksen smsScan.applySmsRules-funktiossa, mutta täällä virhe pysäyttää
 * julkaisun eikä vain ohita riviä: näin kirjoitusvirhe huomataan ennen kuin se päätyy puhelimiin.
 *
 * Komentoriviltä: node tools/sms-rules.mjs  → tulostaa yhteenvedon tai virheet.
 */
import {readFile} from 'node:fs/promises';

const SHARED_HOSTS = [
  'github.io', 'netlify.app', 'vercel.app', 'web.app', 'firebaseapp.com', 'pages.dev', 'workers.dev',
  'r2.dev', 'blogspot.com', 'wixsite.com', 'weebly.com', 'sites.google.com', 'googleusercontent.com',
  'herokuapp.com', 'azurewebsites.net', 'onrender.com', 'glitch.me', 'ngrok.io', 'ngrok-free.app',
  'webflow.io', 'framer.website', 'carrd.co', 'square.site', 'myshopify.com', 'wordpress.com',
  'appspot.com', 'cloudfront.net', 'amazonaws.com', 'duckdns.org', 'translate.goog',
];
const DOMAIN_OK = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
const LIMIT = {domains: 300, tokens: 200, brands: 100, phrases: 10, words: 300, tlds: 100, numbers: 100};
const WORD_KEYS = ['paymentWords', 'threatWords', 'pressureWords', 'credentialWords', 'baitWords',
  'breachWords', 'compensationWords', 'provideVerbs', 'callbackEvents'];
const KNOWN_KEYS = new Set(['_ohje', 'officialDomains', 'brandTokens', 'exactOnlyTokens', 'textBrands',
  ...WORD_KEYS, 'suspiciousTlds', 'shorteners', 'officialNumbers']);

const isDomain = (d) => d.length <= 100 && DOMAIN_OK.test(d)
  && !SHARED_HOSTS.some((h) => d === h || d.endsWith('.' + h));

/** Palauttaa {rules, total} tai heittää virheen, jossa kaikki ongelmat lueteltuna. */
export function validateSmsRules(raw) {
  const errors = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('sms-rules: ei ole JSON-objekti');
  for (const k of Object.keys(raw)) if (!KNOWN_KEYS.has(k)) errors.push(`tuntematon kenttä "${k}"`);

  const list = (key, max, ok, what) => {
    const v = raw[key] ?? [];
    if (!Array.isArray(v)) { errors.push(`${key}: pitää olla lista`); return []; }
    if (v.length > max) errors.push(`${key}: enintään ${max} riviä (nyt ${v.length})`);
    const out = [];
    for (const x of v) {
      if (typeof x !== 'string') { errors.push(`${key}: ${JSON.stringify(x)} ei ole tekstiä`); continue; }
      if (x !== x.trim().toLowerCase()) errors.push(`${key}: "${x}" – käytä pieniä kirjaimia ilman reunavälejä`);
      if (!ok(x.trim().toLowerCase())) errors.push(`${key}: "${x}" – ${what}`);
      else out.push(x.trim().toLowerCase());
    }
    return out;
  };

  const rules = {
    officialDomains: list('officialDomains', LIMIT.domains, isDomain, 'ei kelpaa viralliseksi osoitteeksi (muoto tai yhteinen julkaisualusta)'),
    brandTokens: list('brandTokens', LIMIT.tokens, (t) => /^[a-z0-9]{5,30}$/.test(t), '5–30 merkkiä a–z/0–9 (lyhyet exactOnlyTokens-listaan)'),
    exactOnlyTokens: list('exactOnlyTokens', LIMIT.tokens, (t) => /^[a-z0-9]{3,30}$/.test(t), '3–30 merkkiä a–z/0–9'),
    textBrands: [],
    suspiciousTlds: list('suspiciousTlds', LIMIT.tlds, (t) => /^[a-z]{2,24}$/.test(t), 'pelkkä pääte ilman pistettä'),
    shorteners: list('shorteners', LIMIT.tlds, isDomain, 'ei kelpaa osoitteeksi'),
    officialNumbers: list('officialNumbers', LIMIT.numbers, (n) => /^\+?[\d\s-]{3,20}$/.test(n), 'vain numeroita (välit ja + sallittu)'),
  };
  for (const k of WORD_KEYS) rules[k] = list(k, LIMIT.words, (w) => w.length >= 3 && w.length <= 60 && !/[\n\r]/.test(w), '3–60 merkkiä, yksi rivi');

  const tb = raw.textBrands ?? [];
  if (!Array.isArray(tb)) errors.push('textBrands: pitää olla lista');
  else {
    if (tb.length > LIMIT.brands) errors.push(`textBrands: enintään ${LIMIT.brands}`);
    for (const b of tb) {
      const name = typeof b?.name === 'string' ? b.name.trim() : '';
      if (!name || name.length > 40) { errors.push(`textBrands: nimi puuttuu tai yli 40 merkkiä (${JSON.stringify(b)})`); continue; }
      const ph = Array.isArray(b.phrases) ? b.phrases : [];
      if (ph.length === 0 || ph.length > LIMIT.phrases) errors.push(`textBrands ${name}: 1–${LIMIT.phrases} ilmausta`);
      const phrases = [];
      for (const p of ph) {
        if (typeof p !== 'string' || p.trim().length < 3 || p.trim().length > 40 || /[\n\r]/.test(p)) errors.push(`textBrands ${name}: "${p}" – 3–40 merkkiä`);
        else if (p !== p.trim().toLowerCase()) errors.push(`textBrands ${name}: "${p}" – pienet kirjaimet`);
        else phrases.push(p);
      }
      rules.textBrands.push({name, phrases});
    }
  }

  if (errors.length) throw new Error('sms-rules.json:\n  - ' + errors.join('\n  - '));
  const total = Object.entries(rules).reduce((n, [, v]) => n + v.length, 0);
  return {rules, total};
}

export async function loadSmsRules(path = 'data/sms-rules.json') {
  return validateSmsRules(JSON.parse(await readFile(path, 'utf8')));
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('sms-rules.mjs')) {
  loadSmsRules().then(({rules, total}) => {
    console.log(`sms-rules.json kunnossa: ${total} sääntöä`);
    for (const [k, v] of Object.entries(rules)) if (v.length) console.log(`  ${k}: ${v.length}`);
  }).catch((e) => { console.error(e.message); process.exit(1); });
}
