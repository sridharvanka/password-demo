/* ==========================================================================
   Pattern-aware password strength estimator (zero external dependencies).
   Detects common dictionaries, seasons/months, leetspeak substitutions,
   keyboard walks, year/symbol suffixes, repeated characters, sequences,
   and multi-word passphrases.
   ========================================================================== */

const COMMON_WORDS = new Set([
    "password", "passw0rd", "qwerty", "letmein", "welcome", "admin", "administrator",
    "iloveyou", "monkey", "dragon", "football", "baseball", "sunshine", "princess",
    "trustno", "secret", "opensesame", "security", "linkedin", "shadow", "master",
    "superman", "batman", "football", "soccer", "hockey", "freedom", "whatever",
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "abc", "abcdef", "login", "root", "user",
    "test", "demo", "guest", "default", "changeme", "access", "system", "company",
    "summer", "winter", "spring", "autumn", "fall",
    "january", "february", "march", "april", "may", "june", "july", "august",
    "september", "october", "november", "december",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "india", "hyderabad", "amazon", "meta", "google", "apple", "microsoft",
    "hello", "world", "love", "happy", "smile", "star", "moon", "sun", "fire",
    "water", "blue", "green", "black", "white", "red", "gold", "silver"
]);

const KEYBOARD_ROWS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "abcdefghijklmnopqrstuvwxyz"
];

function deLeet(str) {
    return str
        .toLowerCase()
        .replace(/@/g, "a")
        .replace(/4/g, "a")
        .replace(/8/g, "b")
        .replace(/3/g, "e")
        .replace(/6/g, "g")
        .replace(/1/g, "i")
        .replace(/!/g, "i")
        .replace(/0/g, "o")
        .replace(/5/g, "s")
        .replace(/\$/g, "s")
        .replace(/7/g, "t")
        .replace(/\+/g, "t");
}

export function estimatePool(password) {
    let pool = 0;
    if (/[a-z]/.test(password)) pool += 26;
    if (/[A-Z]/.test(password)) pool += 26;
    if (/[0-9]/.test(password)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(password)) pool += 33;
    return pool || 1;
}

function hasKeyboardOrAlphaSequence(lower) {
    if (lower.length < 4) return false;
    for (const row of KEYBOARD_ROWS) {
        const rev = [...row].reverse().join("");
        for (let i = 0; i <= lower.length - 4; i += 1) {
            const chunk = lower.slice(i, i + 4);
            if (row.includes(chunk) || rev.includes(chunk)) return true;
        }
    }
    return false;
}

function stripPredictableAffixes(raw) {
    // Strip leading/trailing symbols, years (1900-2099), and short digit tails (e.g. 1, 12, 123, 2026!)
    return raw
        .replace(/^[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?~`]+/, "")
        .replace(/[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?~`]+$/, "")
        .replace(/(?:19\d{2}|20\d{2}|\d{1,4})$/, "")
        .replace(/^(?:19\d{2}|20\d{2}|\d{1,4})/, "")
        .replace(/[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?~`]+$/, "");
}

function uniqueCharRatio(str) {
    if (!str) return 0;
    return new Set(str).size / str.length;
}

/**
 * Returns { bits, reason, isPatternShortcut }
 */
export function evaluatePasswordStrength(password) {
    if (!password) {
        return { bits: 0, reason: null, isPatternShortcut: false };
    }

    const pool = estimatePool(password);
    const roughBits = Math.log2(pool) * password.length;
    const lower = password.toLowerCase();

    // 1. Repeated single character or tiny repeated motif (e.g. "aaaaaaaa", "abcabcabc")
    if (/^(.)\1+$/.test(password)) {
        return { bits: Math.min(roughBits, 10), reason: "repeated single character", isPatternShortcut: true };
    }
    if (/^(.{1,3})\1{2,}$/.test(lower)) {
        return { bits: Math.min(roughBits, 16), reason: "repeated short pattern", isPatternShortcut: true };
    }

    // 2. Multi-word passphrase separated by spaces/hyphens/underscores (3+ distinct words)
    const words = password.trim().split(/[\s\-_]+/).filter(Boolean);
    if (words.length >= 3) {
        const uniqueWords = new Set(words.map((w) => w.toLowerCase()));
        // Roughly ~12.9 bits per diceware word; penalize repeated or very common words
        let bits = 0;
        for (const w of uniqueWords) {
            bits += COMMON_WORDS.has(w) ? 9.5 : 12.5;
        }
        // Slight bonus for extra non-letter complexity across a passphrase
        if (/\d/.test(password)) bits += 3;
        if (/[^a-zA-Z0-9\s\-_]/.test(password)) bits += 4;
        const capped = Math.min(roughBits, bits);
        return {
            bits: capped,
            reason: `${words.length}-word passphrase`,
            isPatternShortcut: capped < roughBits - 10
        };
    }

    // 3. Exact or de-leeted dictionary word / season / month + predictable year/digit/symbol affixes
    const coreRaw = stripPredictableAffixes(lower);
    const coreDeLeet = stripPredictableAffixes(deLeet(password));
    const fullDeLeet = deLeet(password);

    // Count how many predictable tweaks (capitalization, leet, year, 1-2 symbols, short digits)
    const hasYear = /(?:19\d{2}|20\d{2})/.test(password);
    const hasSymbol = /[^a-zA-Z0-9]/.test(password);
    const hasLeet = coreRaw !== coreDeLeet;

    if (
        COMMON_WORDS.has(lower)
        || COMMON_WORDS.has(coreRaw)
        || COMMON_WORDS.has(coreDeLeet)
        || COMMON_WORDS.has(fullDeLeet)
    ) {
        let bits = 14;
        if (hasLeet) bits += 4;
        if (hasYear) bits += 4;
        if (hasSymbol) bits += 3;
        if (/[A-Z]/.test(password) && /[a-z]/.test(password)) bits += 2;
        return {
            bits: Math.min(roughBits, bits),
            reason: hasLeet
                ? "common word with leetspeak substitution"
                : hasYear
                    ? "common word + year template"
                    : "common dictionary pattern",
            isPatternShortcut: true
        };
    }

    // 4. Contains a known weak word or keyboard walk inside a short/medium string
    for (const word of COMMON_WORDS) {
        if (word.length >= 5 && (lower.includes(word) || fullDeLeet.includes(word))) {
            const extraChars = Math.max(0, password.length - word.length);
            const estimated = 16 + extraChars * 3.5;
            if (estimated < roughBits - 8) {
                return {
                    bits: Math.min(roughBits, estimated),
                    reason: "contains common dictionary word",
                    isPatternShortcut: true
                };
            }
        }
    }

    if (hasKeyboardOrAlphaSequence(lower)) {
        const estimated = Math.min(roughBits, Math.max(16, (password.length - 3) * 4));
        return {
            bits: estimated,
            reason: "keyboard or sequential pattern",
            isPatternShortcut: true
        };
    }

    // 5. Generic single English-like word + year/digits + trailing symbol (e.g. "Coffee2026!", "Tiger123!")
    if (/^[A-Z]?[a-z]{4,12}(?:19\d{2}|20\d{2}|\d{1,4})[!@#$%^&*?]?$/.test(password)) {
        return {
            bits: Math.min(roughBits, 28),
            reason: "single word + digits/symbol template",
            isPatternShortcut: true
        };
    }

    // 6. Low character diversity penalty
    const ratio = uniqueCharRatio(password);
    if (password.length >= 6 && ratio < 0.5) {
        const penalized = roughBits * (0.45 + ratio * 0.7);
        return { bits: penalized, reason: "low character variety", isPatternShortcut: true };
    }

    return { bits: roughBits, reason: null, isPatternShortcut: false };
}

export function strengthFromBits(bits) {
    if (bits < 28) return { label: "Very guessable", color: "var(--red)", pct: 18 };
    if (bits < 45) return { label: "Weak against offline guessing", color: "var(--amber)", pct: 38 };
    if (bits < 65) return { label: "Reasonable", color: "var(--teal)", pct: 62 };
    if (bits < 90) return { label: "Strong", color: "var(--green)", pct: 82 };
    return { label: "Very strong", color: "var(--green)", pct: 100 };
}
