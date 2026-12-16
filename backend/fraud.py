"""Rule-based scam scorer. Replace/augment with an IndicBERT classifier later."""
import re

RULES = [
    ("advance_fee", r"(processing fee|registration fee|advance|insurance fee|पहले.{0,15}(फीस|शुल्क|पैसे)|प्रोसेसिंग|रजिस्ट्रेशन फीस|फीस जमा)", 40,
     "Asks for money BEFORE giving the loan", "लोन देने से पहले पैसे माँग रहा है"),
    ("otp_pin", r"(\botp\b|\bpin\b|\bcvv\b|password|ओटीपी|पिन|पासवर्ड)", 35,
     "Asks for OTP / PIN / password", "OTP, पिन या पासवर्ड माँग रहा है"),
    ("guaranteed", r"(guaranteed|100%|no documents|without documents|बिना दस्तावेज|गारंटी|बिना गारंटी)", 20,
     "Unrealistic guarantee / no documents needed", "झूठा वादा: बिना कागज़ के पक्का लोन"),
    ("urgency", r"(urgent|today only|last chance|immediately|जल्दी|आज ही|तुरंत|अंतिम मौका)", 15,
     "Creates false urgency", "जल्दबाज़ी करवा रहा है"),
    ("link_apk", r"(https?://|bit\.ly|\.apk|\bapk\b|क्लिक)", 25,
     "Contains a suspicious link or app file", "संदिग्ध लिंक या ऐप भेज रहा है"),
    ("impersonation", r"(kyc|account (will be )?(blocked|closed)|खाता.{0,10}(बंद|ब्लॉक)|pm.?kisan.{0,40}(link|click|apk|लिंक))", 25,
     "Pretends to be a bank or PM-Kisan", "बैंक या पीएम-किसान बनकर धोखा दे रहा है"),
]

def check(text: str) -> dict:
    t = text.lower()
    hits = [(n, w, en, hi) for n, rx, w, en, hi in RULES if re.search(rx, t)]
    score = min(100, sum(w for _, w, _, _ in hits))
    risk = "high" if score >= 60 else "medium" if score >= 30 else "low"
    advice = {
        "high": ("यह धोखा है। कोई पैसा या OTP न दें। अपनी सहकारी बैंक से सीधे पूछें।",
                 "This is a scam. Do not send money or share OTP. Ask your cooperative bank directly."),
        "medium": ("सावधान रहें। पैसे भेजने से पहले बैंक या सहकारी समिति से पूछ लें।",
                   "Be careful. Verify with your bank or cooperative before paying."),
        "low": ("कोई बड़ा खतरा नहीं दिखा, फिर भी पैसे भेजने से पहले पूछ लें।",
                "No major red flags, but still verify before paying."),
    }[risk]
    return {"risk": risk, "score": score,
            "reasons_en": [h[2] for h in hits], "reasons_hi": [h[3] for h in hits],
            "advice_hi": advice[0], "advice_en": advice[1]}
