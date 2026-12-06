'use strict';
// Brand database used to detect impersonation (brand name in a domain that does not
// belong to the brand) and typosquatting (paypa1.com, amaz0n-in.com ...).
const { registrable, suffixOf, levenshtein, isIp } = require('./text');

const BRANDS = [
  { name: 'SBI', tokens: ['sbi', 'onlinesbi', 'statebankofindia'], domains: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in', 'sbicard.com', 'sbilife.co.in', 'sbimf.com', 'onlinesbi.com'] },
  { name: 'HDFC Bank', tokens: ['hdfc', 'hdfcbank'], domains: ['hdfcbank.com', 'hdfc.com', 'hdfcbank.net', 'hdfclife.com', 'hdfcsec.com', 'hdfcergo.com', 'hdfcfund.com'] },
  { name: 'ICICI Bank', tokens: ['icici', 'icicibank'], domains: ['icicibank.com', 'icicidirect.com', 'icicilombard.com', 'iciciprulife.com'] },
  { name: 'Axis Bank', tokens: ['axisbank'], domains: ['axisbank.com', 'axis.bank.in'] },
  { name: 'Kotak', tokens: ['kotak', 'kotakbank'], domains: ['kotak.com', 'kotakbank.com'] },
  { name: 'Punjab National Bank', tokens: ['pnbindia', 'netpnb'], domains: ['pnbindia.in', 'netpnb.com'] },
  { name: 'Bank of Baroda', tokens: ['bankofbaroda', 'barodabank'], domains: ['bankofbaroda.in', 'bankofbaroda.com'] },
  { name: 'Canara Bank', tokens: ['canarabank'], domains: ['canarabank.com', 'canarabank.in'] },
  { name: 'Paytm', tokens: ['paytm'], domains: ['paytm.com', 'paytmbank.com', 'paytm.in'] },
  { name: 'PhonePe', tokens: ['phonepe'], domains: ['phonepe.com'] },
  { name: 'Google', tokens: ['google', 'gmail', 'googlepay', 'gpay'], domains: ['google.com', 'google.co.in', 'gmail.com', 'youtube.com', 'goo.gl', 'g.co', 'withgoogle.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'googlemail.com'] },
  { name: 'Amazon', tokens: ['amazon', 'amzn'], domains: ['amazon.in', 'amazon.com', 'amazon.co.uk', 'amzn.in', 'amzn.to', 'amzn.com', 'a.co'] },
  { name: 'Flipkart', tokens: ['flipkart'], domains: ['flipkart.com', 'fkrt.it', 'fkrt.cc'] },
  { name: 'Microsoft', tokens: ['microsoft', 'office365', 'outlook', 'onedrive'], domains: ['microsoft.com', 'office.com', 'live.com', 'outlook.com', 'microsoftonline.com', 'office365.com', 'windows.com', 'azure.com', 'msn.com', 'bing.com'] },
  { name: 'Apple', tokens: ['apple', 'icloud'], domains: ['apple.com', 'icloud.com'] },
  { name: 'Meta', tokens: ['facebook', 'instagram', 'whatsapp'], domains: ['facebook.com', 'fb.com', 'instagram.com', 'whatsapp.com', 'wa.me', 'meta.com', 'fb.me', 'messenger.com', 'whatsapp.net'] },
  { name: 'Netflix', tokens: ['netflix'], domains: ['netflix.com'] },
  { name: 'PayPal', tokens: ['paypal'], domains: ['paypal.com', 'paypal.me'] },
  { name: 'Income Tax Dept', tokens: ['incometax', 'incometaxindia'], domains: ['incometax.gov.in', 'incometaxindia.gov.in'] },
  { name: 'UIDAI (Aadhaar)', tokens: ['uidai', 'aadhaar', 'aadhar'], domains: ['uidai.gov.in'] },
  { name: 'EPFO', tokens: ['epfo', 'epfindia'], domains: ['epfindia.gov.in', 'epfo.gov.in'] },
  { name: 'IRCTC', tokens: ['irctc'], domains: ['irctc.co.in', 'irctc.com'] },
  { name: 'India Post', tokens: ['indiapost'], domains: ['indiapost.gov.in'] },
  { name: 'FedEx', tokens: ['fedex'], domains: ['fedex.com'] },
  { name: 'DHL', tokens: ['dhl'], domains: ['dhl.com', 'dhl.de'] },
  { name: 'Blue Dart', tokens: ['bluedart'], domains: ['bluedart.com'] },
  { name: 'Delhivery', tokens: ['delhivery'], domains: ['delhivery.com'] },
  { name: 'Jio', tokens: ['jio', 'myjio'], domains: ['jio.com', 'ril.com'] },
  { name: 'Airtel', tokens: ['airtel'], domains: ['airtel.in', 'airtel.com'] },
  { name: 'Vi (Vodafone Idea)', tokens: ['vodafone', 'myvi'], domains: ['myvi.in', 'vodafoneidea.com', 'vodafone.com'] },
  { name: 'BSNL', tokens: ['bsnl'], domains: ['bsnl.co.in'] },
  { name: 'NPCI / BHIM', tokens: ['npci', 'bhim'], domains: ['npci.org.in', 'bhimupi.org.in'] },
  { name: 'Swiggy', tokens: ['swiggy'], domains: ['swiggy.com'] },
  { name: 'Zomato', tokens: ['zomato'], domains: ['zomato.com'] },
  { name: 'Naukri', tokens: ['naukri'], domains: ['naukri.com'] },
  { name: 'LinkedIn', tokens: ['linkedin'], domains: ['linkedin.com'] },
  { name: 'Binance', tokens: ['binance'], domains: ['binance.com'] },
  { name: 'Coinbase', tokens: ['coinbase'], domains: ['coinbase.com'] },
  { name: 'WazirX / CoinDCX', tokens: ['wazirx', 'coindcx'], domains: ['wazirx.com', 'coindcx.com'] },
];

const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'ow.ly', 'shorturl.at', 'tiny.cc', 's.id', 'rebrand.ly', 'bl.ink', 'buff.ly', 'lnkd.in', 'v.gd', 'shorte.st', 'adf.ly', 'tr.ee', 'qr.ae', 'urlz.fr', 'clck.ru', 'cutt.us', 'shrtco.de', 't.ly', 'bit.do', 'mcaf.ee', 'x.co', 'soo.gd', 'chilp.it']);
const SUSPICIOUS_TLDS = new Set(['xyz', 'top', 'click', 'work', 'zip', 'mov', 'icu', 'cfd', 'sbs', 'cyou', 'gq', 'tk', 'ml', 'ga', 'cf', 'buzz', 'rest', 'loan', 'men', 'date', 'win', 'bid', 'vip', 'monster', 'quest', 'pw', 'su', 'lat', 'cam', 'fun', 'site', 'online', 'live', 'shop', 'store', 'link', 'support', 'help', 'today', 'club', 'best', 'one']);
// Free hosting / form builders that scammers abuse because they look legitimate.
const ABUSED_PLATFORMS = ['forms.gle', 'sites.google.com', 'firebaseapp.com', 'web.app', 'pages.dev', 'netlify.app', 'vercel.app', 'github.io', 'blogspot.com', 'wixsite.com', 'weebly.com', '000webhostapp.com', 'glitch.me', 'workers.dev', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'linktr.ee', 't.me', 'telegra.ph', 'webflow.io', 'framer.website', 'godaddysites.com', 'my.canva.site'];

const leetFix = s => s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/4/g, 'a').replace(/7/g, 't');

// brandCheck: is this host official, impersonating a brand, or a lookalike?
function brandCheck(host) {
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  const reg = registrable(host);
  const result = { host, registrable: reg, official: false, brand: null, kind: null, reason: null, points: 0, govAcademic: false, abusedPlatform: null };
  if (!host || isIp(host)) return result;

  if (/\.(gov|nic|edu|ac)\.in$/.test(host) || /\.gov$/.test(host)) result.govAcademic = true;
  result.abusedPlatform = ABUSED_PLATFORMS.find(p => host === p || host.endsWith('.' + p)) || null;

  // 1) Official domain of a known brand
  for (const b of BRANDS) {
    if (b.domains.some(d => reg === d || host === d || host.endsWith('.' + d))) {
      result.official = true; result.brand = b.name; result.kind = 'official';
      return result;
    }
  }

  // 2) Brand token inside someone else's domain (sbi-kyc-update.xyz, hdfcbank.com.verify.top)
  const parts = host.replace(/\.[a-z0-9-]+$/, '').split(/[.\-_]/);
  const flat = host.replace(/[.\-_]/g, '');
  for (const b of BRANDS) {
    for (const t of b.tokens) {
      if (parts.includes(t) || (t.length >= 5 && flat.includes(t))) {
        result.brand = b.name; result.kind = 'brand-in-domain'; result.points = 40;
        result.reason = `"${t}" appears in the domain, but ${reg} is not an official ${b.name} domain`;
        return result;
      }
    }
  }

  // 3) Typosquatting: one or two characters away from an official domain label
  const label = leetFix(reg.split('.')[0]);
  if (label.length >= 5) {
    for (const b of BRANDS) {
      for (const d of b.domains) {
        const dl = d.split('.')[0];
        if (dl.length < 5 || dl === label) continue;
        const dist = levenshtein(label, dl);
        const limit = dl.length >= 8 ? 2 : 1;
        if (dist > 0 && dist <= limit) {
          result.brand = b.name; result.kind = 'typosquat'; result.points = 45;
          result.reason = `${reg} is almost identical to ${d} (${b.name}) but is a different site`;
          return result;
        }
      }
    }
  }
  return result;
}

module.exports = { BRANDS, SHORTENERS, SUSPICIOUS_TLDS, ABUSED_PLATFORMS, brandCheck, suffixOf };
