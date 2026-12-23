/**
 * Värn – DNS-estolistan kokoaminen. Vain juridisesti sallivat lähteet (kaupallinen käyttö ok).
 * Suoja on TIETOTURVAsuoja, ei mainosestäjä: Google Playn Device and Network Abuse -käytäntö kieltää
 * muiden sovellusten mainosten estämisen. StevenBlack (mainokset + seuranta) poistettu 4.11.2026.
 *   - DoH-kiertosuoja (oma kuratointi)                           [universaali]
 *   - CERT Polska -varoituslista (kaupallinen käyttö sallittu): kalastelusivut, VAIN pohjoismaille
 *     ja kansainvälisille brändeille relevantit (~2 500 / ~126 000)  [universaali]
 *   - Oma typosquat (generoitu itse, ei lisenssiä): kalastelu paikallisilta brändeiltä [maakohtainen]
 *
 * URLhaus (abuse.ch) poistettu 2.11.2026: avaimettomat lataukset lopetettiin 21.10.2026 (HTTP 410),
 * ja avaimella kaupallinen käyttö vaatii maksullisen Spamhaus-tilauksen (abuse.ch käyttöehdot 4.1).
 *
 * Aluetietoinen: typosquat generoidaan maakohtaisesti (COUNTRIES). Kansainvälistyminen on vain
 * uuden maan lisäys COUNTRIES-rakenteeseen – moottori ja sovelluksen logiikka pysyvät samoina.
 *
 * Palauttaa: { universal: [...], typosquat: { fi:[...], se:[...] }, stats }
 */

const SOURCES = {
  certpl: "https://hole.cert.pl/domains/v2/domains.txt",
};

const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

// Yleiset pääteosat, joilla huijaussivut esiintyvät (jaetaan kaikille maille maan oman ccTLD:n lisäksi).
const GENERIC_TLDS = ["com", "net", "info", "org", "online", "site", "xyz"];

/**
 * Maakohtaiset brändit, teemasanat ja pääteosat. Lisää uusi maa tähän – ei muuta tarvita.
 * Teemasanat ja brändit ASCII-muodossa (verkkotunnukset ovat ASCII/punycode; huijarit käyttävät
 * ASCII-muunnelmia, esim. "sakerhet" eikä "säkerhet").
 */
export const COUNTRIES = {
  fi: {
    label: "Suomi",
    brands: [
      "posti", "op", "nordea", "spankki", "s-pankki", "danskebank", "danske", "handelsbanken",
      "aktia", "saastopankki", "spop", "omasp", "poppankki",
      "kela", "vero", "omakanta", "kanta", "traficom", "poliisi", "dvv",
      // Huom: "suomi"/"suomifi" poistettu brändeistä – liian geneerisiä (osuvat oikeisiin sanoihin,
      // esim. usomi/soumi). suomi.fi-huijaukset katetaan konkreettisten viranomaisbrändien kautta
      // (kela, vero, omakanta, kanta, traficom, poliisi, dvv) sekä teemasanoilla "suomi"/"-suomi".
      "telia", "elisa", "dna", "verkkokauppa", "tokmanni", "prisma", "kesko", "kruoka",
      "lahitapiola", "pohjola", "fennia", "mandatum", "osuuspankki",
    ],
    // Vain brändi + teemasana (helen-palautus.com), ei kirjainmuunnelmia: nimet ovat lyhyitä tai
    // tavallisia sanoja/etunimiä (hellen, reimaa, suomalainen), jolloin muunnelmat osuisivat
    // oikeisiin sivuihin. Tietomurtojen kohteet IS 17.12.2026.
    themeBrands: [
      "helen", "omahelen", "lumene", "ruohonjuuri", "suomalainen", "suomalainenkirjakauppa",
      "novita", "reima", "nanso", "veke",
      "ikea", // IKEA (IS 20.12.2026, Yotpo-tietomurto)
    ],
    themes: [
      "fi", "-fi", "suomi", "-suomi", "-turvallisuus", "-tunnistautuminen", "-tunnistus",
      "-vahvistus", "-vahvista", "-maksu", "-maksupalautus", "-palautus", "-paivitys",
      "-hyvitys", "-korvaus", "-takuu", "-toimitus", "-tilaus",
      "-tili", "-verkkopankki", "-pankki", "-asiointi", "-kirjautuminen", "-login", "-secure",
    ],
    tlds: ["fi", ...GENERIC_TLDS],
  },
  // Ruotsi: aloituslista, jota laajennetaan ennen Ruotsin-julkaisua. Rakenne on todistettu
  // kahdella maalla, joten lisäys on pelkkää dataa.
  se: {
    label: "Ruotsi",
    brands: [
      "swedbank", "seb", "handelsbanken", "nordea", "lansforsakringar", "icabanken", "ica",
      "skandia", "avanza", "nordnet", "klarna", "bankid", "swish",
      "skatteverket", "forsakringskassan", "csn", "1177", "postnord",
      "telia", "tele2", "comviq", "telenor",
    ],
    themes: [
      "se", "-se", "sverige", "-sverige", "-sakerhet", "-verifiera", "-verifiering",
      "-bekrafta", "-betalning", "-aterbetalning", "-uppdatering", "-konto", "-inloggning",
      "-logga-in", "-login", "-secure", "-bankid", "-swish",
    ],
    tlds: ["se", ...GENERIC_TLDS],
  },
};

/** Värnin kotimarkkina: aina mukana estolistassa (myös ulkomailla olevan suomalaisen suojaksi). */
export const HOME_COUNTRY = "fi";

async function fetchLines(url, authKey) {
  const headers = {"User-Agent": "Varn-ThreatData/1"};
  if (authKey) headers["Auth-Key"] = authKey;
  const res = await fetch(url, {headers});
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  const text = await res.text();
  return text.split("\n");
}

/** Poimii verkkotunnuksen hosts-rivistä ("0.0.0.0 domain" tai "127.0.0.1 domain") tai pelkästä nimestä. */
function extractDomain(line) {
  const s = line.trim();
  if (!s || s.startsWith("#")) return null;
  const parts = s.split(/\s+/);
  let domain = parts.length >= 2 ? parts[1] : parts[0];
  domain = domain.toLowerCase().replace(/\.$/, "");
  if (domain === "localhost" || domain === "0.0.0.0" || domain === "::1") return null;
  return DOMAIN_RE.test(domain) ? domain : null;
}

/**
 * CERT Polskan lista on tehty puolalaisia vastaan kohdistetuille huijauksille (~126 000 domainia,
 * 6 kk). Suomalaiselle hyödylliset ovat ne, jotka jäljittelevät kansainvälisiä tai pohjoismaisia
 * brändejä tai ovat pohjoismaisilla maatunnuksilla. Muut (Allegro, InPost, PKO …) jätetään pois,
 * jottei paketti ja Suojan muisti kasva turhaan. Mittaus 3.11.2026: 2 440 + 198 osumaa.
 */
// Pitkät brändit: osamerkkijono riittää (huijausdomainit liimaavat sanoja yhteen: allyoposti.store).
const CERTPL_BRANDS_LONG = [
  "posti", "postnord", "matkahuolto", "budbee", "nordea", "danske", "osuuspankki", "saastopankki",
  "handelsbanken", "swedbank", "aktia", "omakanta", "traficom", "mobilepay", "klarna", "revolut",
  "vinted", "paypal", "netflix", "spotify", "disney", "microsoft", "office365", "outlook",
  "icloud", "apple", "facebook", "instagram", "whatsapp", "telegram", "linkedin", "booking",
  "airbnb", "amazon", "binance", "coinbase", "steam", "fedex",
];
// Lyhyet: vain sanan alussa (dhl-pl.top, dhlpaket…), ettei satunnaisiin merkkijonoihin osuta.
const CERTPL_BRANDS_SHORT = ["dhl", "ups", "dpd", "gls", "op", "kela", "vero", "dna", "elisa", "telia", "ikea"];
const CERTPL_NORDIC_TLD = /\.(fi|se|no|dk|is|ax)$/;
const CERTPL_SHORT_RE = new RegExp(`(^|[.-])(${CERTPL_BRANDS_SHORT.join("|")})`);

export function certPlRelevant(domain) {
  if (CERTPL_NORDIC_TLD.test(domain)) return true;
  if (CERTPL_SHORT_RE.test(domain)) return true;
  return CERTPL_BRANDS_LONG.some((b) => domain.includes(b));
}

async function loadHostsSource(url, authKey) {
  const out = new Set();
  let rejected = 0;
  for (const line of await fetchLines(url, authKey)) {
    const d = extractDomain(line);
    if (d) out.add(d);
    else if (line.trim() && !line.trim().startsWith("#")) rejected++;
  }
  return {domains: out, rejected};
}

/**
 * Tunnetut oikeat verkkotunnukset, joita EI koskaan estetä, vaikka generaattori ne tuottaisi.
 * Turvaverkko muunnosten törmäyksille (lyhyen brändin muunnos osuu oikeaan sanaan tai toiseen
 * brändiin). Jos huomaat väärän osuman listalla, lisää domain tähän – se pudotetaan rakennuksessa.
 * Sisältää myös brändien omat oikeat domainit: niitä ei saa koskaan estää.
 */
export const KNOWN_GOOD = new Set([
  // Tunnettu törmäys: aktia-pankin näppäinvaihdosta syntyy "katia" – oikea lankamerkki, ei huijaus.
  "katia.com", "katia.es",
  // Suomi – viranomaiset, pankit ja kauppa (oikeat sivustot, ei koskaan estoon)
  "posti.fi", "op.fi", "osuuspankki.fi", "nordea.fi", "nordea.com", "danskebank.fi",
  "handelsbanken.fi", "aktia.fi", "saastopankki.fi", "omasp.fi", "poppankki.fi", "s-pankki.fi",
  "kela.fi", "vero.fi", "omakanta.fi", "kanta.fi", "traficom.fi", "poliisi.fi", "suomi.fi", "dvv.fi",
  "telia.fi", "elisa.fi", "dna.fi", "verkkokauppa.com", "tokmanni.fi", "prisma.fi", "kesko.fi",
  "lahitapiola.fi", "pohjola.fi", "fennia.fi", "mandatum.fi",
  // Ruotsi – viranomaiset ja pankit
  "swedbank.se", "seb.se", "handelsbanken.se", "nordea.se", "lansforsakringar.se", "icabanken.se",
  "ica.se", "skandia.se", "avanza.se", "nordnet.se", "klarna.com", "bankid.com", "skatteverket.se",
  "forsakringskassan.se", "csn.se", "1177.se", "postnord.se", "telia.se", "tele2.se", "comviq.se",
  "telenor.se",
]);

// Muunnoskohtaiset pituusrajat: lyhyillä brändeillä muunnokset osuvat liian usein oikeisiin sanoihin.
const MIN_MUTATION_LEN = 4; // leet-korvaus & kahdennus (p0sti ok; lyhyemmistä tulee roskaa)
const MIN_SWAP_LEN = 7;     // näppäinvaihto on pahin (aktia→katia, suomi→usomi) – vain pitkät brändit

/**
 * Geneerinen typosquat-generaattori: brändeistä muunnelmat (leet-korvaus, kirjaimen kahdennus,
 * näppäinvaihto, teemasanat) yhdistettynä pääteosiin. Kieliriippumaton moottori.
 *
 * Väärien osumien minimointi:
 *  - leet & kahdennus vain vähintään MIN_MUTATION_LEN merkin brändeille,
 *  - näppäinvaihto vain vähintään MIN_SWAP_LEN merkin brändeille JA ilman ensimmäistä kirjainparia
 *    (juuri ensimmäisen parin vaihto tuottaa useimmin oikean sanan: aktia→katia, suomi→usomi),
 *  - teemasanat (brandi+"-maksu" ym.) sallitaan aina: brändiankkuroituna ne ovat yksiselitteisiä,
 *  - lopuksi KNOWN_GOOD-suodatin pudottaa tunnetut oikeat domainit.
 */
export function generateTyposquat(brands, themes, tlds, knownGood = KNOWN_GOOD) {
  const out = new Set();
  const leet = {o: "0", i: "1", l: "1", a: "4", e: "3", s: "5"};
  const brandList = Array.isArray(brands) ? brands : [];
  const themeList = Array.isArray(themes) ? themes : [];
  const tldList = Array.isArray(tlds) ? tlds : GENERIC_TLDS;

  for (const brand of brandList) {
    const variants = new Set();
    // 1. kirjainten korvaus (leet) – vain riittävän pitkät brändit
    if (brand.length >= MIN_MUTATION_LEN) {
      for (let i = 0; i < brand.length; i++) {
        const c = brand[i];
        if (leet[c]) variants.add(brand.slice(0, i) + leet[c] + brand.slice(i + 1));
      }
    }
    // 2. kirjaimen kahdennus – vain riittävän pitkät brändit
    if (brand.length >= MIN_MUTATION_LEN) {
      for (let i = 0; i < brand.length; i++) {
        variants.add(brand.slice(0, i + 1) + brand[i] + brand.slice(i + 1));
      }
    }
    // 3. viereiset vaihdot (näppäimistövirheet) – vain pitkät brändit, ei ensimmäistä paria
    if (brand.length >= MIN_SWAP_LEN) {
      for (let i = 1; i < brand.length - 1; i++) {
        variants.add(brand.slice(0, i) + brand[i + 1] + brand[i] + brand.slice(i + 2));
      }
    }
    // 4. pääte + huijausten teemasanat – aina (brändiankkuroitu)
    for (const theme of themeList) variants.add(brand + theme);

    for (const v of variants) {
      if (v === brand) continue; // oikeaa brändiä ei estetä (eri domain)
      if (v.length < 4) continue; // liian lyhyt muunnos aiheuttaisi vääriä estoja (esim. 0p.com)
      for (const tld of tldList) {
        const domain = `${v}.${tld}`;
        if (!DOMAIN_RE.test(domain)) continue;
        if (knownGood.has(domain)) continue; // turvaverkko: älä estä tunnettua oikeaa domainia
        out.add(domain);
      }
    }
  }
  return out;
}

/** Yhden maan typosquat-lista. */
export function generateCountryTyposquat(code) {
  const c = COUNTRIES[code];
  if (!c) return new Set();
  const out = generateTyposquat(c.brands, c.themes, c.tlds);
  for (const brand of c.themeBrands || []) {
    for (const theme of c.themes) {
      if (!theme.startsWith("-")) continue; // vain "-maksu"-tyyppiset; "fi"/"suomi" ilman viivaa osuisi oikeisiin nimiin
      for (const tld of c.tlds) {
        const domain = `${brand}${theme}.${tld}`;
        if (DOMAIN_RE.test(domain) && !KNOWN_GOOD.has(domain)) out.add(domain);
      }
    }
  }
  return out;
}

/** Säilytetään vanhan nimen vuoksi (= Suomi). */
export function generateFinnishTyposquat() {
  return generateCountryTyposquat("fi");
}

/**
 * Tunnettujen DoH-palvelimien verkkotunnukset. Estämällä nämä selaimet, jotka käyttävät omaa
 * salattua DNS:ää, putoavat takaisin järjestelmän DNS:ään (Värnin suodattimeen).
 * EI sisällä Värnin omia palvelimia (cloudflare-dns.com, dns.google), jotka toimivat tunnelin ohi.
 */
export function dohBypassDomains() {
  return [
    "chrome.cloudflare-dns.com", "mozilla.cloudflare-dns.com", "firefox.dns.nextdns.io",
    "doh.opendns.com",
    "dns.adguard.com", "dns-family.adguard.com", "dns-unfiltered.adguard.com",
    "doh.cleanbrowsing.org",
    "dns.nextdns.io",
    "doh.dns.sb", "dns.sb",
    "doh.libredns.gr",
    "dns.adguard-dns.com",
    "freedns.controld.com",
    "doh.mullvad.net", "dns.mullvad.net",
    "dns10.quad9.net", "dns11.quad9.net", "dns9.quad9.net",
    "doh-fi.blahdns.com", "doh-de.blahdns.com",
    "ordns.he.net",
  ];
}

/**
 * Viranomaisen julkisesti nimeämät huijausosoitteet. Lisää vain osoite, jonka viranomainen tai yritys
 * itse on nimennyt huijaukseksi, ja lähde perään. Ei uutisen kommentteja tai omia arvauksia.
 */
export const REPORTED = [
  "kanta.fit", // OmaKannan väärennetty kirjautumissivu: Kyberturvallisuuskeskus, viikkokatsaus 50/2026
];

/**
 * Kokoaa estolistan. Universaali osa (kalastelusivut, DoH-kierto) on sama
 * kaikkialla; typosquat on maakohtainen. Palauttaa universaalin listan ja maakohtaiset listat
 * erikseen, jotta sovellus voi ladata käyttäjän alueen mukaan.
 */
export async function buildBlocklist(options = {}) {
  const universal = new Set();
  const stats = {};

  // CERT Polska (kaupallinen käyttö sallittu, mainintaa ei vaadita) – vain relevantit
  try {
    const cp = await loadHostsSource(SOURCES.certpl);
    let kept = 0;
    cp.domains.forEach((d) => {
      if (certPlRelevant(d)) {
        universal.add(d);
        kept++;
      }
    });
    stats.certpl = {total: cp.domains.size, kept};
  } catch (e) {
    stats.certpl = `ohitettu: ${e.message}`;
  }

  // DoH-kiertosuoja – universaali
  const doh = dohBypassDomains();
  doh.forEach((d) => universal.add(d));
  stats.dohBypass = doh.length;

  // Viranomaisen nimeämät huijausosoitteet – universaali
  REPORTED.forEach((d) => universal.add(d));
  stats.reported = REPORTED.length;

  // Maakohtainen typosquat
  const typosquat = {};
  const tstats = {};
  for (const code of Object.keys(COUNTRIES)) {
    const set = generateCountryTyposquat(code);
    typosquat[code] = [...set].sort();
    tstats[code] = set.size;
  }
  stats.typosquat = tstats;

  // Suodata myös universaalilista tunnetuista oikeista domaineista (turvaverkko ylävirran datalle).
  const universalClean = [...universal].filter((d) => !KNOWN_GOOD.has(d)).sort();
  return {universal: universalClean, typosquat, stats};
}
