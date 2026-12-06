'use strict';
// Rule engine: fast, explainable heuristics that run on every input (no API needed).
// Each rule has points, a manipulation tactic, an optional scam-type hint and a reason in en/hi/te.
const { brandCheck } = require('./brands');
const { registrable } = require('./text');

const R = (id, pts, tactic, type, re, reason, opts = {}) => ({ id, pts, tactic, type, re, reason, ...opts });

const RULES = [
  R('urgency', 14, 'urgency', null, [
    /\b(urgent(ly)?|immediately|right now|act now|asap|last chance|final (notice|warning|reminder)|expires? (today|soon|tonight|in \d+)|(within|in) \d+ ?(hours?|hrs?|minutes?|mins?)|today only|limited time|hurry|turant|jaldi|abhi|slots? (close|closing)|limited (slots|seats|spots)|before (the )?(offer|slots?|seats?|spots?) (ends?|close[sd]?|expires?))\b/gi,
    /(तुरंत|जल्दी|अभी|आज ही|२४ घंटे|24 घंटे)/g,
    /(వెంటనే|ఇప్పుడే|త్వరగా|ఈరోజే|24 గంటల)/g,
  ], {
    en: 'Creates time pressure so you act before thinking',
    hi: 'जल्दबाज़ी का दबाव बनाता है ताकि आप सोचे बिना कदम उठाएं',
    te: 'ఆలోచించకముందే చర్య తీసుకునేలా సమయ ఒత్తిడి పెడుతుంది',
  }),
  R('threat_block', 18, 'fear', 'phishing_bank', [
    /\b(account|card|sim|number|service|connection|upi|wallet|kyc|id|profile)\b[^.\n]{0,40}\b(blocked|suspended|deactivated|closed|frozen|disconnected|expired?|terminated|restricted|limited|disabled|on hold|stops? working|temporarily restricted)\b/gi,
    /\bwill be (blocked|suspended|disabled|closed|terminated|deactivated|deleted|disconnected)\b/gi,
    /\b(khata|account) band\b/gi,
    /(ब्लॉक|बंद हो जाएगा|निलंबित)/g,
    /(బ్లాక్|నిలిపివేయబడ|మూసివేయబడ)/g,
  ], {
    en: 'Threatens to block or close your account or service',
    hi: 'आपका खाता या सेवा बंद करने की धमकी देता है',
    te: 'మీ ఖాతా లేదా సేవను నిలిపివేస్తామని బెదిరిస్తుంది',
  }),
  R('legal_threat', 14, 'fear', 'authority_impersonation', [
    /\b(legal action|arrest warrant|arrested|arrest|police|cbi|narcotics|customs officer|court|fir|case (is )?registered|money laundering|cyber ?crime|trai|supreme court)\b/gi,
    /(गिरफ्तार|पुलिस|कानूनी कार्रवाई)/g,
    /(అరెస్ట్|పోలీస్|చట్టపరమైన చర్య)/g,
  ], {
    en: 'Uses fear of police, courts or legal action',
    hi: 'पुलिस, अदालत या कानूनी कार्रवाई का डर दिखाता है',
    te: 'పోలీసులు, కోర్టు లేదా చట్టపరమైన చర్యల భయాన్ని చూపిస్తుంది',
  }),
  R('digital_arrest', 40, 'authority', 'authority_impersonation', [
    /digital arrest/gi,
    /video call[^.\n]{0,40}(police|cbi|officer|inspector)/gi,
    /(stay|remain) on (the|this) (video )?(call|line)|do not disconnect (the |this )?call/gi,
    /(cyber cell|cyber crime branch|crime branch)[^.\n]{0,60}(call|aadhaar|money laundering|case)/gi,
    /(your (aadhaar|sim|account|number|name))[^.\n]{0,40}(used|linked|involved)[^.\n]{0,40}(money laundering|illegal|crime|fraud|terror)/gi,
    /parcel[^.\n]{0,70}(drugs|illegal|contraband|narcotic|fake passports?)/gi,
    /(drugs|illegal items?)[^.\n]{0,50}(parcel|package|courier)/gi,
  ], {
    en: '"Digital arrest" or fake officer video-call script, a known fraud pattern',
    hi: '"डिजिटल अरेस्ट" या नकली अधिकारी वीडियो कॉल, एक जानी-पहचानी ठगी',
    te: '"డిజిటల్ అరెస్ట్" లేదా నకిలీ అధికారి వీడియో కాల్, తెలిసిన మోసం పద్ధతి',
  }),
  R('otp_request', 30, 'fear', 'otp_theft', [
    /\b(share|send|give|tell|provide|enter|reply with|forward|read out|confirm)\b[^.\n]{0,30}\b(otp|pin|cvv|password|passcode|mpin|upi pin|card number|aadhaar|pan|(verification|security|login|confirmation) code|\d-?digit (code|otp|pin))\b/gi,
    /\b(otp|pin|cvv|mpin)\b[^.\n]{0,20}\b(share|send|forward|tell|batao|bhejo)\b/gi,
    /(ओटीपी|पिन)[^.\n]{0,20}(बताएं|भेजें|शेयर)/g,
  ], {
    en: 'Asks you to share an OTP, PIN, password or card detail. Real banks never ask for these',
    hi: 'OTP, पिन, पासवर्ड या कार्ड की जानकारी मांगता है। असली बैंक कभी नहीं मांगते',
    te: 'OTP, పిన్, పాస్‌వర్డ్ లేదా కార్డ్ వివరాలు అడుగుతుంది. నిజమైన బ్యాంకులు ఎప్పుడూ అడగవు',
  }, { negGuard: true }),
  R('credential_request', 20, 'urgency', 'fake_kyc', [
    /\b(verify|update|confirm|validate|re-?activate|complete|renew)\b[^.\n]{0,25}\b(kyc|pan|aadhaar|account|details|identity|bank|card|password|profile|information|credentials)\b/gi,
    /(केवाईसी|ई-केवाईसी)[^.\n]{0,25}(अपडेट|सत्यापित|पूरा)/g,
    /(కేవైసీ)[^.\n]{0,25}(అప్‌డేట్|నవీకరించ)/g,
  ], {
    en: 'Asks you to verify or update personal or account details',
    hi: 'आपसे व्यक्तिगत या खाते की जानकारी सत्यापित/अपडेट करने को कहता है',
    te: 'వ్యక్తిగత లేదా ఖాతా వివరాలను ధృవీకరించమని/అప్‌డేట్ చేయమని అడుగుతుంది',
  }),
  R('kyc', 12, 'authority', 'fake_kyc', [
    /\bkyc\b|\be-?kyc\b|\bpan (card )?(update|verification|link(ing)?)\b|\baadhaar (update|link(ing)?|verification)\b/gi,
    /केवाईसी/g, /కేవైసీ/g,
  ], {
    en: 'Mentions KYC / PAN / Aadhaar updates, a very common phishing bait',
    hi: 'KYC / PAN / आधार अपडेट का ज़िक्र, ठगों का आम बहाना',
    te: 'KYC / PAN / ఆధార్ అప్‌డేట్ ప్రస్తావన, మోసగాళ్ల సాధారణ ఎర',
  }),
  R('click_link', 10, 'urgency', null, [
    /\b(click|tap|open|visit|log ?in|login|follow|use)\b[^.\n]{0,25}\b(link|below|here|url|website|portal)\b/gi,
    /\b(link|url)\b[^.\n]{0,15}\bbelow\b/gi,
    /(लिंक)[^.\n]{0,15}(क्लिक|खोलें)/g,
    /(లింక్)[^.\n]{0,15}(క్లిక్|ఓపెన్)/g,
  ], {
    en: 'Pushes you to click a link',
    hi: 'आपको लिंक पर क्लिक करने के लिए प्रेरित करता है',
    te: 'లింక్‌పై క్లిక్ చేయమని ప్రోత్సహిస్తుంది',
  }),
  R('reward_lottery', 20, 'greed', 'lottery_prize', [
    /\b(you('ve| have)? (won|been selected|been chosen)|congratulations|lucky (draw|winner)|lottery|jackpot|reward points|cashback of|claim (your )?(prize|reward|gift)|gift card|free (iphone|gift|recharge|data)|inaam|lottery jeeta)\b/gi,
    /(इनाम|लॉटरी|बधाई हो|आपने जीता)/g,
    /(బహుమతి|లాటరీ|గెలుచుకున్నారు|అభినందనలు)/g,
  ], {
    en: 'Promises a prize, reward or free gift you never asked for',
    hi: 'ऐसे इनाम या मुफ्त उपहार का वादा जो आपने कभी मांगा नहीं',
    te: 'మీరు అడగని బహుమతి లేదా ఉచిత కానుక వాగ్దానం చేస్తుంది',
  }),
  R('advance_fee', 28, 'greed', 'lottery_prize', [
    /\b(processing|registration|delivery|customs|clearance|handling|insurance|refundable|security|activation|release|shipping|settlement) (fee|charges?|deposit|amount)\b/gi,
    /\bpay\b[^.\n]{0,25}\b(shipping|courier|delivery) (cost|fee|charges?)?\b/gi,
    /\bpay (a )?(small|nominal|token)\b/gi,
    /\b(deposit|pay|transfer|send)\b[^.\n]{0,30}\bto (claim|receive|release|unlock|activate|withdraw)\b/gi,
  ], {
    en: 'Asks for a fee or deposit before giving you something. Classic advance-fee fraud',
    hi: 'कुछ देने से पहले शुल्क या जमा मांगता है। यह एडवांस-फ़ी ठगी है',
    te: 'ఏదైనా ఇవ్వడానికి ముందే రుసుము లేదా డిపాజిట్ అడుగుతుంది. ఇది అడ్వాన్స్-ఫీ మోసం',
  }),
  R('job_scam', 24, 'greed', 'fake_job', [
    /\b(work from home|part[- ]time (job|work)|earn (up to )?(₹|rs\.?|inr|\$)?\s?\d[\d,]*\s*(\/|per|a)\s*(day|hour|week)|daily (income|payout|salary)|no (experience|interview) (needed|required)|like (and|&) (subscribe|share)|youtube (videos|likes)|task[- ]based|data entry job|hiring (urgent|now)|apply on (whatsapp|telegram))\b/gi,
    /\b(whatsapp|telegram)\b[^.\n]{0,30}\b(job|hr|recruiter|task|work)\b/gi,
    /\b(job|hr|recruiter|task|work)\b[^.\n]{0,30}\b(on|via|through) (whatsapp|telegram)\b/gi,
    /\b(paying|pays|salary|income|earn(ing)?)\b[^.\n]{0,25}(₹|rs\.?|inr|\$|usd)?\s?\d[\d,]*\s*(\/|per|a)\s*(day|hour|week)\b/gi,
    /\b(shortlisted|selected)\b[^.\n]{0,40}\b(role|job|position|vacancy)\b[^.\n]{0,60}\b(no interview|remote|work from home|data entry)\b/gi,
    /\bno interview\b/gi,
    /(घर बैठे|पार्ट टाइम जॉब|रोज़ाना कमाएं)/g,
    /(ఇంటి నుండి పని|పార్ట్ టైమ్ జాబ్)/g,
  ], {
    en: 'Easy-money job offer (high pay, no skills, contact over WhatsApp/Telegram)',
    hi: 'आसान कमाई वाली नौकरी (ज़्यादा पैसा, बिना अनुभव, WhatsApp/Telegram पर संपर्क)',
    te: 'సులభ సంపాదన ఉద్యోగ ఆఫర్ (ఎక్కువ జీతం, అనుభవం అవసరం లేదు, WhatsApp/Telegram లో సంప్రదింపు)',
  }),
  R('investment', 22, 'greed', 'investment_crypto', [
    /\b(guaranteed (returns?|profit)|double your (money|investment)|\d{2,3}% (return|profit|monthly|weekly)|trading (signal|group|tips)|stock tips|ipo allotment|vip (group|channel)|insider|risk[- ]free|crypto|bitcoin|forex)\b/gi,
  ], {
    en: 'Promises guaranteed or very high investment returns',
    hi: 'निवेश पर पक्के या बहुत ज़्यादा मुनाफ़े का वादा',
    te: 'పెట్టుబడిపై హామీ లేదా చాలా ఎక్కువ లాభాల వాగ్దానం',
  }),
  R('delivery', 14, 'urgency', 'delivery_parcel', [
    /\b(parcel|package|courier|shipment|consignment)\b[^.\n]{0,60}\b(held|on hold|stuck|undelivered|failed|pending|customs|address|reschedule|redeliver|seized)\b/gi,
    /\b(delivery|address) (failed|incomplete|issue|update)\b/gi,
  ], {
    en: 'Fake delivery problem used to get you to click or pay',
    hi: 'डिलीवरी की नकली समस्या, ताकि आप क्लिक करें या पैसे दें',
    te: 'క్లిక్ చేయించడానికి లేదా చెల్లింపు చేయించడానికి నకిలీ డెలివరీ సమస్య',
  }),
  R('upi_refund', 34, 'greed', 'upi_refund', [
    /\b(refund|cashback|reversal)\b[^.\n]{0,50}\b(upi|scan|qr|collect request|approve|pin|accept)\b/gi,
    /\b(scan (this )?qr|accept (the )?collect request|enter (your )?upi pin to receive|approve the request)\b/gi,
    /\bsent (the )?(money|payment|amount)[^.\n]{0,30}by mistake\b/gi,
  ], {
    en: 'UPI refund/QR trick. You never need a PIN or QR scan to RECEIVE money',
    hi: 'UPI रिफंड/QR की चाल। पैसे पाने के लिए पिन या QR स्कैन की ज़रूरत नहीं होती',
    te: 'UPI రీఫండ్/QR ఉచ్చు. డబ్బు పొందడానికి పిన్ లేదా QR స్కాన్ అవసరం లేదు',
  }),
  R('secrecy', 18, 'secrecy', 'authority_impersonation', [
    /\b(do not|don'?t|never) (tell|share this|inform|discuss)[^.\n]{0,30}\b(anyone|family|bank|friends|police)\b/gi,
    /\bkeep (this )?(secret|confidential|private)\b|\bbetween us\b/gi,
    /(किसी को न बताएं|किसी को मत बताना|गोपनीय रखें)/g,
    /(ఎవరికీ చెప్పవద్దు|రహస్యంగా ఉంచండి)/g,
  ], {
    en: 'Tells you to keep it secret from family, bank or police',
    hi: 'परिवार, बैंक या पुलिस से इसे गुप्त रखने को कहता है',
    te: 'కుటుంబం, బ్యాంకు లేదా పోలీసులకు చెప్పవద్దని అంటుంది',
  }),
  R('authority', 8, 'authority', null, [
    /\b(rbi|reserve bank|income tax|it department|uidai|trai|cbi|customs|ministry|government of india|sebi|epfo|bank manager|customer care executive|senior officer|cyber cell)\b/gi,
  ], {
    en: 'Claims to come from an official authority',
    hi: 'किसी सरकारी/आधिकारिक संस्था से होने का दावा करता है',
    te: 'అధికారిక సంస్థ నుండి వచ్చినట్లు చెప్పుకుంటుంది',
  }),
  R('contact_number', 16, 'trust', null, [
    /\b(call|contact|whatsapp|text|message|dial)\b[^.\n]{0,25}(\+?91[\s-]?)?[6-9]\d{9}\b/gi,
    /\b(call|contact|whatsapp|text|message|dial)\b[^.\n]{0,25}\[PHONE_\d+\]/gi,
    /\bt\.me\/|\bwa\.me\//gi,
    /\b(telegram|whatsapp|dm)\b[^.\n]{0,25}@\w{3,}/gi,
    /\b(text|message|dm|contact|reach)\b[^.\n]{0,15}\b(our|the) (recruiter|hr|agent|manager|officer)\b/gi,
  ], {
    en: 'Asks you to contact a personal mobile number instead of an official channel',
    hi: 'आधिकारिक चैनल की जगह किसी निजी मोबाइल नंबर पर संपर्क करने को कहता है',
    te: 'అధికారిక మార్గం బదులు వ్యక్తిగత మొబైల్ నంబర్‌ను సంప్రదించమని అడుగుతుంది',
  }),
  R('apk_remote', 32, 'fear', 'malicious_app', [
    /\b(install|download)\b[^.\n]{0,30}\b(apk|app)\b|\.apk\b|\banydesk\b|\bteamviewer\b|\bquick ?support\b|\bremote (access|support|app)\b/gi,
  ], {
    en: 'Asks you to install an app or remote-access tool, which can give criminals control of your phone',
    hi: 'ऐप या रिमोट-एक्सेस टूल इंस्टॉल करने को कहता है, जिससे ठग आपके फ़ोन पर कब्ज़ा कर सकते हैं',
    te: 'యాప్ లేదా రిమోట్-యాక్సెస్ టూల్ ఇన్‌స్టాల్ చేయమని అడుగుతుంది, దీంతో మోసగాళ్లు మీ ఫోన్‌ను నియంత్రించగలరు',
  }),
  R('utility_bill', 24, 'fear', 'utility_bill', [
    /\b(electricity|power|bijli)\b[^.\n]{0,40}\b(disconnect(ed|ion)?|cut|bill (not|unpaid|pending|overdue))\b/gi,
    /\blast date[^.\n]{0,20}bill\b/gi,
  ], {
    en: 'Fake electricity or utility disconnection notice',
    hi: 'बिजली/यूटिलिटी कनेक्शन कटने का नकली नोटिस',
    te: 'విద్యుత్/యుటిలిటీ కనెక్షన్ కట్ అవుతుందనే నకిలీ నోటీసు',
  }),
  R('loan_scam', 20, 'greed', 'loan_scam', [
    /\b(instant|quick|pre[- ]?approved|no (cibil|documents?|collateral))\b[^.\n]{0,30}\bloan\b/gi,
    /\b(zero|no) paperwork\b|\binstant disbursal\b/gi,
    /\bloan (approved|sanctioned)\b[^.\n]{0,40}\b(fee|processing|pay)\b/gi,
  ], {
    en: 'Instant loan offer that asks for fees or app installs',
    hi: 'तुरंत लोन का ऑफ़र जिसमें शुल्क या ऐप इंस्टॉल मांगा जाता है',
    te: 'రుసుము లేదా యాప్ ఇన్‌స్టాల్ అడిగే తక్షణ లోన్ ఆఫర్',
  }),
  R('tech_support', 28, 'fear', 'tech_support', [
    /\b(virus (detected|found|alert)|your (computer|device|phone) (is|has been) (infected|hacked|compromised)|microsoft (support|security)|call (tech|support)|security alert[^.\n]{0,20}call)\b/gi,
    /\b(technician|tech support)\b/gi,
    /\b(pc|computer|laptop|device|phone)\b[^.\n]{0,30}\b(infect(ed|ion)|virus|malware|hacked|compromised)\b/gi,
  ], {
    en: 'Fake virus or security alert telling you to call or install something',
    hi: 'नकली वायरस/सुरक्षा चेतावनी जो कॉल करने या कुछ इंस्टॉल करने को कहती है',
    te: 'కాల్ చేయమని లేదా ఏదైనా ఇన్‌స్టాల్ చేయమని చెప్పే నకిలీ వైరస్/భద్రతా హెచ్చరిక',
  }),
  R('family_emergency', 26, 'trust', 'family_emergency', [
    /\b(hi (mum|mom|dad)|this is my new (number|phone)|lost my phone[^.\n]{0,30}(number|whatsapp)|new number[^.\n]{0,20}save)\b/gi,
  ], {
    en: '"Hi Mum / new number" impersonation of a family member',
    hi: '"हाय मम्मी / नया नंबर" वाली रिश्तेदार बनकर ठगी',
    te: '"హాయ్ అమ్మా / కొత్త నంబర్" కుటుంబ సభ్యుడిలా నటించే మోసం',
  }),
  R('pay_individual', 22, 'greed', 'authority_impersonation', [
    /\b(upi id|upi handle)\b/gi,
    /[a-z0-9._-]{3,}@(okaxis|oksbi|okhdfcbank|okicici|ybl|paytm|upi|apl|ibl|axl|axisbank|sbi|icici|hdfcbank|postbank|airtel|jio)\b/gi,
    /\bpay\b[^.\n]{0,25}\b(to|officer|agent|sir|madam)\b[^.\n]{0,25}(account|upi|number)/gi,
  ], {
    en: 'Asks you to pay a private person or personal UPI ID instead of an official account',
    hi: 'आधिकारिक खाते की जगह किसी निजी व्यक्ति या निजी UPI ID में भुगतान करने को कहता है',
    te: 'అధికారిక ఖాతా బదులు వ్యక్తిగత వ్యక్తి లేదా వ్యక్తిగత UPI ID కి చెల్లించమని అడుగుతుంది',
  }),
  R('challan', 18, 'fear', 'generic_phishing', [
    /\b(e-?challan|traffic (challan|fine)|challan (is )?(pending|unpaid|due))\b/gi,
  ], {
    en: 'Fake traffic-fine / challan notice, a common payment-link scam',
    hi: 'नकली ट्रैफ़िक चालान नोटिस, भुगतान-लिंक वाली आम ठगी',
    te: 'నకిలీ ట్రాఫిక్ చలాన్ నోటీసు, చెల్లింపు లింక్ మోసం',
  }),
  R('generic_greeting', 6, 'trust', null, [
    /\b(dear (customer|user|sir|madam|valued|account holder|member|beneficiary)|valued customer|respected (customer|sir))\b/gi,
  ], {
    en: 'Generic greeting instead of your real name',
    hi: 'आपके नाम की जगह सामान्य संबोधन',
    te: 'మీ పేరు బదులు సాధారణ సంబోధన',
  }),
  R('money_request', 16, 'greed', null, [
    /\b(send|transfer|pay|deposit)\b[^.\n]{0,20}(₹|rs\.?|inr|\$|usd)\s?\d/gi,
    /(₹|rs\.?|inr)\s?\d[\d,]*[^.\n]{0,30}\b(pay|send|transfer|deposit)\b[^.\n]{0,20}\b(immediately|now|today|urgent)\b/gi,
    /\b(gift ?cards?|itunes|google play card|western union|bitcoin atm)\b/gi,
  ], {
    en: 'Asks you to send or pay money',
    hi: 'आपसे पैसे भेजने या भुगतान करने को कहता है',
    te: 'డబ్బు పంపమని లేదా చెల్లించమని అడుగుతుంది',
  }),
];

// Signals that suggest a genuine automated message (they LOWER the score).
const LEGIT = [
  R('legit_otp', -22, null, null, [
    /\b(do not|don'?t|never)\s+(share|disclose)\b[^.\n]{0,40}\b(otp|pin|cvv|password)\b/gi,
    /\bis your (otp|one[- ]time password|verification code|login code)\b/gi,
    /\b(otp|code|password)\s*(is|:)\s*(\d{4,8}|\[CODE_\d+\])/gi,
    /\bvalid for \d+ ?(min|minutes|mins)\b/gi,
  ], { en: 'Looks like a standard OTP notice that warns you not to share the code', hi: 'सामान्य OTP संदेश जैसा, जो कोड साझा न करने की चेतावनी देता है', te: 'కోడ్ షేర్ చేయవద్దని హెచ్చరించే సాధారణ OTP సందేశంలా ఉంది' }),
  R('legit_txn', -12, null, null, [
    /\b(debited|credited|spent|withdrawn|received)\b[^.\n]{0,40}\b(a\/c|acct|account|card)\b[^.\n]{0,15}[x*]{1,}\d{3,4}\b/gi,
    /\b(a\/c|acct|account|card)\b[^.\n]{0,15}[x*]{2,}\d{3,4}\b/gi,
  ], { en: 'Looks like a normal transaction alert (masked account number, no request)', hi: 'सामान्य लेन-देन अलर्ट जैसा (छिपा खाता नंबर, कोई मांग नहीं)', te: 'సాధారణ లావాదేవీ అలర్ట్‌లా ఉంది (మాస్క్ చేసిన ఖాతా నంబర్, ఎలాంటి అభ్యర్థన లేదు)' }),
  R('legit_booking', -10, null, null, [
    /\b(booking|appointment|reservation|ticket|order) (is )?(confirmed|scheduled|placed|shipped|out for delivery)\b/gi,
    /\b(your order|your appointment|your booking)\b[^.\n]{0,40}\b(confirmed|scheduled|placed|shipped|delivered)\b/gi,
  ], { en: 'Looks like a normal order or booking confirmation', hi: 'सामान्य ऑर्डर/बुकिंग पुष्टि जैसा', te: 'సాధారణ ఆర్డర్/బుకింగ్ నిర్ధారణలా ఉంది' }),
];

function isNegated(norm, idx, len) {
  const win = norm.slice(Math.max(0, idx - 35), idx + len).toLowerCase();
  return /(do not|don'?t|dont|never|not to|must not|should not|shouldn'?t|kisi ko nahi|mat )\s*(ever\s+)?(share|send|give|tell|disclose|forward|provide|reveal|read)/.test(win);
}

function findAll(re, text, negGuard) {
  const spans = [];
  const r = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
  let m;
  while ((m = r.exec(text))) {
    if (m[0].length === 0) { r.lastIndex++; continue; }
    if (negGuard && isNegated(text, m.index, m[0].length)) continue;
    spans.push({ start: m.index, end: m.index + m[0].length, text: m[0] });
    if (spans.length >= 6) break;
  }
  return spans;
}

// ---- Email header analysis ----
function analyzeHeaders(text) {
  const h = {};
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.match(/^(From|Reply-To|Return-Path|Received-SPF|Authentication-Results|Sender):\s*(.+)$/i);
    if (m) h[m[1].toLowerCase()] = ((h[m[1].toLowerCase()] || '') + ' ' + m[2]).trim();
  }
  if (!h.from && !h['authentication-results'] && !h['received-spf']) return null;
  const sig = [];
  const dom = s => { const m = String(s || '').match(/@([a-z0-9.-]+\.[a-z]{2,})/i); return m ? m[1].toLowerCase() : null; };
  const auth = ((h['authentication-results'] || '') + ' ' + (h['received-spf'] || '')).toLowerCase();
  if (/spf=(fail|softfail|none|permerror)|^\s*(fail|softfail)/.test(auth)) sig.push({ id: 'hdr_spf', pts: 22, severity: 'high', text: 'SPF check failed: the sending server is not authorised for this domain' });
  if (/dkim=(fail|none|permerror)/.test(auth)) sig.push({ id: 'hdr_dkim', pts: 18, severity: 'medium', text: 'DKIM signature failed or missing: the message may have been forged or altered' });
  if (/dmarc=(fail|none)/.test(auth)) sig.push({ id: 'hdr_dmarc', pts: 24, severity: 'high', text: 'DMARC check failed: the sender domain does not vouch for this email' });
  const fromD = dom(h.from), replyD = dom(h['reply-to']), retD = dom(h['return-path']);
  if (fromD && replyD && registrable(fromD) !== registrable(replyD)) sig.push({ id: 'hdr_reply', pts: 20, severity: 'high', text: `Replies would go to a different domain (${replyD}) than the sender (${fromD})` });
  if (fromD && retD && registrable(fromD) !== registrable(retD)) sig.push({ id: 'hdr_return', pts: 10, severity: 'medium', text: `Return-Path domain (${retD}) differs from the From domain (${fromD})` });
  if (fromD) {
    const bc = brandCheck(fromD);
    const display = (h.from || '').replace(/<.*$/, '').toLowerCase();
    if (bc.kind && bc.kind !== 'official') sig.push({ id: 'hdr_brand', pts: 35, severity: 'high', text: `Sender domain ${fromD}: ${bc.reason}` });
    else if (!bc.official && /(bank|paypal|amazon|microsoft|apple|google|netflix|hdfc|sbi|icici|paytm)/.test(display)) sig.push({ id: 'hdr_display', pts: 30, severity: 'high', text: `Display name claims a known brand but the address is from ${fromD}` });
  }
  return { from: fromD, signals: sig };
}

// ---- main entry ----
// original: raw text, normalized: de-obfuscated text, flags: normalizer flags
function runRules({ original, normalized, urls = [], flags = {}, headers = null }) {
  const hits = [];
  const typeScores = {};
  const tactics = {};
  const hasUrl = urls.length > 0;

  for (const rule of RULES) {
    let spansOrig = [];
    let matchedNorm = false;
    for (const re of rule.re) {
      if (!matchedNorm) matchedNorm = findAll(re, normalized, rule.negGuard).length > 0 || findAll(re, original, rule.negGuard).length > 0;
      spansOrig = spansOrig.concat(findAll(re, original, rule.negGuard));
    }
    if (!matchedNorm) continue;
    const pts = rule.pts;
    hits.push({ id: rule.id, points: pts, tactic: rule.tactic, type: rule.type, reason: rule.reason, spans: spansOrig.slice(0, 6), severity: pts >= 28 ? 'high' : pts >= 14 ? 'medium' : 'low', kind: 'rule' });
    if (rule.type) typeScores[rule.type] = (typeScores[rule.type] || 0) + pts;
    if (rule.tactic) tactics[rule.tactic] = (tactics[rule.tactic] || 0) + pts;
  }

  // Style signals
  const letters = (original.match(/[A-Za-z]/g) || []).length;
  const caps = (original.match(/[A-Z]/g) || []).length;
  if (letters > 30 && caps / letters > 0.55) {
    hits.push({ id: 'shouting', points: 6, tactic: 'urgency', type: null, reason: { en: 'Mostly capital letters (shouting to create alarm)', hi: 'ज़्यादातर बड़े अक्षर (घबराहट पैदा करने के लिए)', te: 'ఎక్కువగా పెద్ద అక్షరాలు (భయం కలిగించడానికి)' }, spans: [], severity: 'low', kind: 'rule' });
    tactics.urgency = (tactics.urgency || 0) + 6;
  }
  if ((original.match(/!{3,}/g) || []).length) {
    hits.push({ id: 'exclaim', points: 4, tactic: 'urgency', type: null, reason: { en: 'Excessive exclamation marks', hi: 'बहुत ज़्यादा विस्मयादिबोधक चिह्न', te: 'అధిక ఆశ్చర్యార్థక చిహ్నాలు' }, spans: [], severity: 'low', kind: 'rule' });
  }
  const obf = (flags.confusables || 0) + (flags.zeroWidth || 0) + (flags.spaced || 0);
  if (obf > 0) {
    hits.push({ id: 'obfuscation', points: 14, tactic: null, type: null, reason: { en: 'Hidden characters, lookalike letters or spaced-out words used to dodge spam filters', hi: 'स्पैम फ़िल्टर से बचने के लिए छिपे अक्षर, मिलते-जुलते अक्षर या अलग-अलग किए शब्द', te: 'స్పామ్ ఫిల్టర్లను తప్పించడానికి దాచిన అక్షరాలు, పోలిన అక్షరాలు లేదా విడదీసిన పదాలు' }, spans: [], severity: 'medium', kind: 'rule' });
  }

  // Combination bonuses (signals that reinforce each other)
  const has = id => hits.some(h => h.id === id);
  if (hasUrl && (has('urgency') || has('threat_block') || has('legal_threat'))) {
    hits.push({ id: 'combo_link_pressure', points: 10, tactic: 'urgency', type: null, reason: { en: 'A link combined with pressure or threats is the classic phishing recipe', hi: 'लिंक के साथ दबाव या धमकी, फ़िशिंग का क्लासिक तरीका', te: 'లింక్‌తో పాటు ఒత్తిడి లేదా బెదిరింపు, ఫిషింగ్ యొక్క క్లాసిక్ పద్ధతి' }, spans: [], severity: 'medium', kind: 'combo' });
  }
  if (hasUrl && has('otp_request')) {
    hits.push({ id: 'combo_link_otp', points: 10, tactic: 'fear', type: 'otp_theft', reason: { en: 'A link plus a request for codes suggests a fake login page', hi: 'लिंक के साथ कोड की मांग नकली लॉगिन पेज का संकेत है', te: 'లింక్‌తో పాటు కోడ్‌ల అభ్యర్థన నకిలీ లాగిన్ పేజీని సూచిస్తుంది' }, spans: [], severity: 'high', kind: 'combo' });
  }

  // Email headers
  if (headers) {
    for (const s of headers.signals) {
      hits.push({ id: s.id, points: s.pts, tactic: 'trust', type: 'generic_phishing', reason: { en: s.text, hi: s.text, te: s.text }, spans: [], severity: s.severity, kind: 'header' });
    }
  }

  let scam = hits.reduce((a, h) => a + h.points, 0);

  // Legit credits only apply when there is no link and no strong scam signal
  const legit = [];
  const strong = hits.some(h => ['otp_request', 'digital_arrest', 'advance_fee', 'upi_refund', 'apk_remote', 'contact_number'].includes(h.id));
  for (const rule of LEGIT) {
    let ok = false;
    for (const re of rule.re) if (findAll(re, normalized, false).length) { ok = true; break; }
    if (ok) legit.push({ id: rule.id, points: rule.pts, reason: rule.reason, applied: !hasUrl && !strong });
  }
  const credit = legit.filter(l => l.applied).reduce((a, l) => a + l.points, 0);
  const K = Math.max(0, Math.min(100, scam + credit));
  return { hits, legit, K, rawScam: scam, credit, typeScores, tactics };
}

module.exports = { runRules, analyzeHeaders, RULES, LEGIT };
