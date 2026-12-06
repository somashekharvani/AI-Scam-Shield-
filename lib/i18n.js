'use strict';
// Server-side localised strings for the local engine (English, Hindi, Telugu).
// When a Gemini key is configured, the model writes the explanation in any language;
// these strings still provide labels and the offline fallback.
const L3 = (en, hi, te) => ({ en, hi, te });

const TYPES = {
  fake_kyc: L3('Fake KYC / account update', 'नकली KYC / खाता अपडेट', 'నకిలీ KYC / ఖాతా అప్‌డేట్'),
  phishing_bank: L3('Bank phishing', 'बैंक फ़िशिंग', 'బ్యాంక్ ఫిషింగ్'),
  upi_refund: L3('UPI refund / QR trick', 'UPI रिफंड / QR चाल', 'UPI రీఫండ్ / QR ఉచ్చు'),
  lottery_prize: L3('Lottery / prize scam', 'लॉटरी / इनाम ठगी', 'లాటరీ / బహుమతి మోసం'),
  fake_job: L3('Fake job offer', 'नकली नौकरी ऑफ़र', 'నకిలీ ఉద్యోగ ఆఫర్'),
  investment_crypto: L3('Investment / crypto scam', 'निवेश / क्रिप्टो ठगी', 'పెట్టుబడి / క్రిప్టో మోసం'),
  tech_support: L3('Tech-support scam', 'टेक-सपोर्ट ठगी', 'టెక్-సపోర్ట్ మోసం'),
  delivery_parcel: L3('Parcel / delivery scam', 'पार्सल / डिलीवरी ठगी', 'పార్సెల్ / డెలివరీ మోసం'),
  authority_impersonation: L3('Fake officer / digital arrest', 'नकली अधिकारी / डिजिटल अरेस्ट', 'నకిలీ అధికారి / డిజిటల్ అరెస్ట్'),
  utility_bill: L3('Utility bill scam', 'बिजली/बिल ठगी', 'విద్యుత్/బిల్లు మోసం'),
  loan_scam: L3('Instant loan scam', 'तुरंत लोन ठगी', 'తక్షణ లోన్ మోసం'),
  family_emergency: L3('Family impersonation', 'रिश्तेदार बनकर ठगी', 'కుటుంబ సభ్యుడిలా నటించే మోసం'),
  otp_theft: L3('OTP / code theft', 'OTP / कोड चोरी', 'OTP / కోడ్ దొంగతనం'),
  malicious_app: L3('Malicious app / APK', 'हानिकारक ऐप / APK', 'హానికర యాప్ / APK'),
  generic_phishing: L3('Phishing', 'फ़िशिंग', 'ఫిషింగ్'),
  none: L3('No scam pattern found', 'कोई ठगी पैटर्न नहीं मिला', 'మోసం నమూనా కనపడలేదు'),
};
const TACTICS = {
  urgency: L3('Urgency', 'जल्दबाज़ी', 'తొందర'),
  fear: L3('Fear', 'डर', 'భయం'),
  authority: L3('Fake authority', 'झूठा अधिकार', 'నకిలీ అధికారం'),
  greed: L3('Greed / reward', 'लालच', 'ఆశ'),
  secrecy: L3('Secrecy', 'गोपनीयता', 'రహస్యం'),
  trust: L3('Fake trust', 'झूठा भरोसा', 'నకిలీ నమ్మకం'),
};
const VERDICT = {
  safe: L3('Looks safe', 'सुरक्षित लगता है', 'సురక్షితంగా కనిపిస్తోంది'),
  suspicious: L3('Suspicious', 'संदिग्ध', 'అనుమానాస్పదం'),
  dangerous: L3('Dangerous', 'खतरनाक', 'ప్రమాదకరం'),
};
const DO_NOW = {
  dangerous: {
    en: ['Do not click any link or open any attachment', 'Do not reply, call back or send money', 'Block the sender and delete the message', 'If you already shared a code or paid, call your bank right now and dial 1930 (India cyber-crime helpline)', 'Report it at cybercrime.gov.in'],
    hi: ['किसी लिंक या अटैचमेंट को न खोलें', 'जवाब न दें, वापस कॉल न करें और पैसे न भेजें', 'भेजने वाले को ब्लॉक करें और संदेश डिलीट करें', 'अगर आपने कोड बताया या पैसे भेजे हैं तो तुरंत बैंक को कॉल करें और 1930 (साइबर अपराध हेल्पलाइन) डायल करें', 'cybercrime.gov.in पर शिकायत दर्ज करें'],
    te: ['ఏ లింక్ లేదా అటాచ్‌మెంట్‌ను తెరవకండి', 'సమాధానం ఇవ్వకండి, తిరిగి కాల్ చేయకండి, డబ్బు పంపకండి', 'పంపినవారిని బ్లాక్ చేసి సందేశాన్ని తొలగించండి', 'మీరు కోడ్ చెప్పినా లేదా డబ్బు పంపినా వెంటనే బ్యాంకుకు కాల్ చేసి 1930 (సైబర్ క్రైమ్ హెల్ప్‌లైన్) కు డయల్ చేయండి', 'cybercrime.gov.in లో ఫిర్యాదు చేయండి'],
  },
  suspicious: {
    en: ['Do not click the link or call the number in the message', 'Check using the official app or website that you type yourself', 'Call the organisation on the number printed on your card or official site', 'Ask a family member or friend before you do anything', 'If it still feels wrong, report it at cybercrime.gov.in'],
    hi: ['संदेश में दिए लिंक पर क्लिक न करें और नंबर पर कॉल न करें', 'खुद टाइप किए आधिकारिक ऐप या वेबसाइट से जाँच करें', 'कार्ड या आधिकारिक साइट पर छपे नंबर पर संस्था को कॉल करें', 'कुछ भी करने से पहले परिवार या दोस्त से पूछें', 'फिर भी शक हो तो cybercrime.gov.in पर रिपोर्ट करें'],
    te: ['సందేశంలోని లింక్‌పై క్లిక్ చేయకండి, నంబర్‌కు కాల్ చేయకండి', 'మీరే టైప్ చేసిన అధికారిక యాప్ లేదా వెబ్‌సైట్‌లో తనిఖీ చేయండి', 'కార్డ్ లేదా అధికారిక సైట్‌లోని నంబర్‌కు సంస్థను కాల్ చేయండి', 'ఏదైనా చేయడానికి ముందు కుటుంబ సభ్యుడు లేదా స్నేహితుడిని అడగండి', 'ఇంకా అనుమానం ఉంటే cybercrime.gov.in లో నివేదించండి'],
  },
  safe: {
    en: ['No strong warning signs, but stay alert', 'If it asks for money or codes later, stop and re-check', 'When unsure, use the official app or website you type yourself'],
    hi: ['कोई बड़ा खतरे का संकेत नहीं, फिर भी सावधान रहें', 'बाद में पैसे या कोड मांगे जाएं तो रुकें और दोबारा जाँचें', 'शक हो तो खुद टाइप किए आधिकारिक ऐप/वेबसाइट का इस्तेमाल करें'],
    te: ['పెద్ద హెచ్చరిక సంకేతాలు లేవు, అయినా జాగ్రత్తగా ఉండండి', 'తర్వాత డబ్బు లేదా కోడ్‌లు అడిగితే ఆగి మళ్లీ తనిఖీ చేయండి', 'సందేహం ఉంటే మీరే టైప్ చేసిన అధికారిక యాప్/వెబ్‌సైట్ ఉపయోగించండి'],
  },
};
const DO_NOT = {
  dangerous: {
    en: ['Never share OTP, PIN, CVV, passwords or card numbers', 'Never install apps or remote-control tools on someone\'s request', 'Never pay a fee to receive a prize, job or refund'],
    hi: ['OTP, पिन, CVV, पासवर्ड या कार्ड नंबर कभी साझा न करें', 'किसी के कहने पर ऐप या रिमोट-कंट्रोल टूल इंस्टॉल न करें', 'इनाम, नौकरी या रिफंड पाने के लिए कभी शुल्क न दें'],
    te: ['OTP, పిన్, CVV, పాస్‌వర్డ్ లేదా కార్డ్ నంబర్ ఎప్పుడూ చెప్పకండి', 'ఎవరో చెప్పారని యాప్‌లు లేదా రిమోట్ టూల్స్ ఇన్‌స్టాల్ చేయకండి', 'బహుమతి, ఉద్యోగం లేదా రీఫండ్ కోసం ఎప్పుడూ రుసుము చెల్లించకండి'],
  },
  suspicious: {
    en: ['Do not share codes or personal details', 'Do not rush. Scammers want you to hurry', 'Do not trust a link just because it looks official'],
    hi: ['कोड या व्यक्तिगत जानकारी साझा न करें', 'जल्दबाज़ी न करें, ठग यही चाहते हैं', 'सिर्फ़ आधिकारिक दिखने पर लिंक पर भरोसा न करें'],
    te: ['కోడ్‌లు లేదా వ్యక్తిగత వివరాలు చెప్పకండి', 'తొందరపడకండి, మోసగాళ్లు కోరుకునేది అదే', 'అధికారికంగా కనిపిస్తుందని లింక్‌ను నమ్మకండి'],
  },
  safe: {
    en: ['Do not share OTPs or PINs with anyone, even if they sound official'],
    hi: ['OTP या पिन किसी से साझा न करें, भले ही वह आधिकारिक लगे'],
    te: ['అధికారికంగా అనిపించినా OTP లేదా పిన్ ఎవరికీ చెప్పకండి'],
  },
};
const TYPE_TIP = {
  fake_kyc: L3('Banks never ask you to update KYC through a link or SMS. Visit your branch or the official app.', 'बैंक कभी लिंक या SMS से KYC अपडेट करने को नहीं कहते। शाखा या आधिकारिक ऐप पर जाएं।', 'బ్యాంకులు లింక్ లేదా SMS ద్వారా KYC అప్‌డేట్ అడగవు. శాఖను లేదా అధికారిక యాప్‌ను సందర్శించండి.'),
  phishing_bank: L3('Open your bank app yourself. Never log in through a message link.', 'अपना बैंक ऐप खुद खोलें। संदेश के लिंक से लॉगिन न करें।', 'మీ బ్యాంక్ యాప్‌ను మీరే తెరవండి. సందేశంలోని లింక్ ద్వారా లాగిన్ అవ్వకండి.'),
  upi_refund: L3('You never enter a PIN or scan a QR to RECEIVE money.', 'पैसे पाने के लिए पिन डालने या QR स्कैन करने की ज़रूरत नहीं होती।', 'డబ్బు పొందడానికి పిన్ నమోదు చేయడం లేదా QR స్కాన్ చేయడం అవసరం లేదు.'),
  lottery_prize: L3('You cannot win a contest you never entered. Real prizes never need a fee.', 'जिस प्रतियोगिता में भाग नहीं लिया उसे जीत नहीं सकते। असली इनाम के लिए शुल्क नहीं लगता।', 'మీరు పాల్గొనని పోటీలో గెలవలేరు. నిజమైన బహుమతికి రుసుము ఉండదు.'),
  fake_job: L3('Real employers never charge for a job or pay for likes and tasks.', 'असली नियोक्ता नौकरी के लिए पैसे नहीं लेते और न ही लाइक/टास्क के लिए देते हैं।', 'నిజమైన యజమానులు ఉద్యోగానికి డబ్బు తీసుకోరు, లైక్‌లు/టాస్క్‌లకు చెల్లించరు.'),
  investment_crypto: L3('No real investment guarantees returns. Check SEBI registration.', 'कोई असली निवेश मुनाफ़े की गारंटी नहीं देता। SEBI पंजीकरण जाँचें।', 'ఏ నిజమైన పెట్టుబడీ లాభాలకు హామీ ఇవ్వదు. SEBI రిజిస్ట్రేషన్ చూడండి.'),
  tech_support: L3('Companies do not show phone numbers in virus pop-ups. Close the page.', 'कंपनियां वायरस पॉप-अप में फ़ोन नंबर नहीं दिखातीं। पेज बंद करें।', 'కంపెనీలు వైరస్ పాప్-అప్‌లలో ఫోన్ నంబర్లు చూపించవు. పేజీని మూసివేయండి.'),
  delivery_parcel: L3('Track parcels only on the courier\'s official site using your tracking number.', 'पार्सल सिर्फ़ कूरियर की आधिकारिक साइट पर ट्रैकिंग नंबर से देखें।', 'పార్సెల్‌ను కొరియర్ అధికారిక సైట్‌లో ట్రాకింగ్ నంబర్‌తో మాత్రమే చూడండి.'),
  authority_impersonation: L3('No police or agency arrests anyone over a video call or takes money. Hang up and call 1930.', 'कोई पुलिस/एजेंसी वीडियो कॉल पर गिरफ़्तारी या पैसे नहीं मांगती। कॉल काटें और 1930 पर कॉल करें।', 'ఏ పోలీసు/సంస్థా వీడియో కాల్‌లో అరెస్ట్ చేయదు, డబ్బు అడగదు. కాల్ కట్ చేసి 1930 కు కాల్ చేయండి.'),
  utility_bill: L3('Pay bills only in the provider\'s official app or website.', 'बिल सिर्फ़ प्रदाता के आधिकारिक ऐप/वेबसाइट पर भरें।', 'బిల్లులను ప్రొవైడర్ అధికారిక యాప్/వెబ్‌సైట్‌లో మాత్రమే చెల్లించండి.'),
  loan_scam: L3('Borrow only from RBI-registered lenders and never pay a fee first.', 'सिर्फ़ RBI-पंजीकृत ऋणदाता से लें और पहले कोई शुल्क न दें।', 'RBI నమోదిత రుణదాతల నుండి మాత్రమే తీసుకోండి, ముందుగా రుసుము చెల్లించకండి.'),
  family_emergency: L3('Call your relative on their old number before sending money.', 'पैसे भेजने से पहले रिश्तेदार को उनके पुराने नंबर पर कॉल करें।', 'డబ్బు పంపే ముందు మీ బంధువును వారి పాత నంబర్‌కు కాల్ చేయండి.'),
  otp_theft: L3('An OTP is the key to your money. Never tell it to anyone.', 'OTP आपके पैसे की चाबी है। इसे किसी को न बताएं।', 'OTP మీ డబ్బుకు తాళం చెవి. ఎవరికీ చెప్పకండి.'),
  malicious_app: L3('Install apps only from Google Play or the App Store. Never open .apk files from messages.', 'ऐप सिर्फ़ Google Play/App Store से इंस्टॉल करें। संदेश में आई .apk फ़ाइल न खोलें।', 'యాప్‌లను Google Play/App Store నుండి మాత్రమే ఇన్‌స్టాల్ చేయండి. సందేశాలలోని .apk ఫైల్స్ తెరవకండి.'),
  generic_phishing: L3('Go to the website by typing its address yourself, not through a message link.', 'वेबसाइट का पता खुद टाइप करके जाएं, संदेश के लिंक से नहीं।', 'వెబ్‌సైట్ చిరునామాను మీరే టైప్ చేసి వెళ్లండి, సందేశంలోని లింక్ ద్వారా కాదు.'),
};
const PHRASE = {
  verdict_dangerous: L3('This message is very likely a scam.', 'यह संदेश बहुत संभवतः ठगी है।', 'ఈ సందేశం చాలావరకు మోసమే.'),
  verdict_suspicious: L3('This message has warning signs. Treat it as unsafe until you verify it another way.', 'इस संदेश में खतरे के संकेत हैं। दूसरे तरीके से जाँचने तक इसे असुरक्षित मानें।', 'ఈ సందేశంలో హెచ్చరిక సంకేతాలు ఉన్నాయి. మరో విధంగా ధృవీకరించే వరకు దీన్ని సురక్షితం కాదనే భావించండి.'),
  verdict_safe: L3('No strong scam signs were found.', 'ठगी के कोई मज़बूत संकेत नहीं मिले।', 'మోసానికి బలమైన సంకేతాలు కనపడలేదు.'),
  reasons: L3('Main reasons', 'मुख्य कारण', 'ప్రధాన కారణాలు'),
  simple_danger: L3('Do not trust this message.', 'इस संदेश पर भरोसा न करें।', 'ఈ సందేశాన్ని నమ్మకండి.'),
  simple_sus: L3('Be careful. This message may be a trick.', 'सावधान रहें। यह संदेश चाल हो सकता है।', 'జాగ్రత్త. ఈ సందేశం ఉచ్చు కావచ్చు.'),
  simple_safe: L3('This looks normal, but never share your codes.', 'यह सामान्य लगता है, फिर भी अपने कोड किसी को न बताएं।', 'ఇది సాధారణంగా కనిపిస్తోంది, అయినా మీ కోడ్‌లను ఎవరికీ చెప్పకండి.'),
};
const norm = lang => (['en', 'hi', 'te'].includes(lang) ? lang : 'en');
const pick = (obj, lang) => (obj ? obj[norm(lang)] || obj.en : '');

module.exports = { TYPES, TACTICS, VERDICT, DO_NOW, DO_NOT, TYPE_TIP, PHRASE, pick, norm };
