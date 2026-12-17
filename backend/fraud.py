"""Scam detector: fast rules first, optional LLM second opinion (set ANTHROPIC_API_KEY)."""
import json, os, re

# (name, regex, weight, English reason, Hindi reason)
RULES = [
 ("advance_fee",
  r"(processing fee|registration fee|insurance fee|security deposit|\badvance\b|pay tax|pay (rs\.?|₹)?\s?[\d,]+ (as )?(fee|tax)"
  r"|(send|pay)\s+(rs\.?|₹)\s?[\d,]+\s+to\s+(get|receive|claim|release|unlock)"
  r"|पहले.{0,25}(फीस|शुल्क|पैसे|जमा|भेज|डिपॉजिट)|pehle.{0,25}(fee|paisa|jama|bhej|rs)|सिक्योरिटी डिपॉजिट|रजिस्ट्रेशन फीस|प्रोसेसिंग फीस|फीस जमा)",
  40, "Asks for money BEFORE giving the loan or prize", "लोन या इनाम देने से पहले पैसे माँग रहा है"),
 ("otp_pin_request",
  r"((share|send|tell|give|reply with|bata|batao|bhejo|बताइए|बताएं|भेजें)\W+(\w+\W+){0,4}(otp|pin|cvv|ओटीपी|पिन|password|पासवर्ड)"
  r"|(otp|pin|cvv|ओटीपी|पिन|पासवर्ड).{0,30}(bata|बताइए|बताएं|भेजें|required|needed|share kar))",
  35, "Asks you to share OTP / PIN / password", "OTP, पिन या पासवर्ड माँग रहा है"),
 ("guaranteed",
  r"(guaranteed|100%|no documents|without documents|no cibil|bina cibil|bina document|बिना दस्तावेज|बिना गारंटी|गारंटी|instant (cash )?loan|24 ghante)",
  20, "Unrealistic promise (guaranteed / no documents)", "झूठा वादा: बिना कागज़ के पक्का लोन"),
 ("urgency", r"(urgent|today only|last chance|immediately|जल्दी|आज ही|तुरंत|turant|अंतिम मौका|abhi click)",
  15, "Creates false urgency", "जल्दबाज़ी करवा रहा है"),
 ("link_apk", r"(https?://|bit\.ly|\.apk|\bapk\b|क्लिक|\bclick\b|install our app)",
  25, "Contains a suspicious link or app file", "संदिग्ध लिंक या ऐप भेज रहा है"),
 ("threat_impersonation",
  r"(account (will be )?(blocked|closed)|खाता.{0,10}(बंद|ब्लॉक)|band ho jayega|ब्लॉक हो जाएगा|कनेक्शन.{0,15}कट|कट जाएगा|"
  r"pm.?kisan.{0,40}(link|click|apk|लिंक)|bank manager|बैंक मैनेजर|kyc (expire|update now)|kyc अपडेट)",
  25, "Threatens you or pretends to be a bank / government office", "डराकर या बैंक/सरकार बनकर धोखा दे रहा है"),
 ("prize", r"(\bwon\b|lottery|लॉटरी|selected for|congratulations|बधाई)",
  25, "Claims you won a prize or were selected", "इनाम जीतने का झूठा दावा"),
 ("usury", r"(\d+\s?%\s?(per|a|/)\s?day|प्रतिदिन|daily interest)",
  30, "Extremely high interest rate", "बहुत ज़्यादा ब्याज"),
]
NEGATION = r"(do not|don't|never|मत|न)\s+share[^.]*\.?|किसी को न बताएं|किसी से साझा न करें"

ADVICE = {
 "high": ("यह धोखा है। कोई पैसा या OTP न दें। अपनी सहकारी बैंक से सीधे पूछें।",
          "This is a scam. Do not send money or share OTP. Ask your cooperative bank directly."),
 "medium": ("सावधान रहें। पैसे भेजने से पहले बैंक या सहकारी समिति से पूछ लें।",
            "Be careful. Verify with your bank or cooperative before paying."),
 "low": ("कोई बड़ा खतरा नहीं दिखा, फिर भी पैसे भेजने से पहले पूछ लें।",
         "No major red flags, but still verify before paying."),
}

def _risk(score): return "high" if score >= 60 else "medium" if score >= 30 else "low"

def check(text: str) -> dict:
    """Rules only: instant, free, works offline."""
    t = re.sub(NEGATION, "", text.lower())
    hits = [(w, en, hi) for _, rx, w, en, hi in RULES if re.search(rx, t)]
    score = min(100, sum(h[0] for h in hits)); risk = _risk(score)
    return {"risk": risk, "score": score, "source": "rules",
            "reasons_en": [h[1] for h in hits], "reasons_hi": [h[2] for h in hits],
            "advice_hi": ADVICE[risk][0], "advice_en": ADVICE[risk][1]}

PROMPT = """You protect rural Indian farmers from loan and payment scams.
Classify the message (Hindi, Hinglish or English). Scam signs: money demanded before a loan/prize, requests for OTP/PIN/CVV,
fake KYC/account-block threats, fake PM-Kisan or bank links/APKs, impossible interest, guaranteed approval, pressure to act now.
Real messages: bank credit/debit alerts, OTPs with a "do not share" warning, EMI reminders, family chat, mandi/weather info.
Reply with ONLY JSON: {"risk":"high|medium|low","score":0-100,"reasons_en":[max 3 short],"reasons_hi":[same in simple Hindi],
"advice_hi":"one short sentence in simple Hindi","advice_en":"one short sentence"}
Message: """

def check_llm(text: str) -> dict:
    import anthropic  # pip install anthropic
    client = anthropic.Anthropic(timeout=8.0)
    r = client.messages.create(model=os.environ.get("GF_MODEL", "claude-haiku-5-5"), max_tokens=400,
                               messages=[{"role": "user", "content": PROMPT + text}])
    raw = re.sub(r"^```(json)?|```$", "", r.content[0].text.strip(), flags=re.M).strip()
    d = json.loads(raw)
    assert d["risk"] in ADVICE
    d["source"] = "llm"
    return d

def check_hybrid(text: str) -> dict:
    """Rules decide obvious scams instantly; the LLM double-checks everything else. Falls back to rules on any error."""
    res = check(text)
    if res["risk"] == "high" or not os.environ.get("ANTHROPIC_API_KEY"):
        return res
    try:
        return check_llm(text)
    except Exception:
        return res
