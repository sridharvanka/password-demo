import test from "node:test";
import assert from "node:assert/strict";
import { evaluatePasswordStrength, strengthFromBits } from "./strength.js";

test("rates P@ssw0rd1 as very guessable (not reasonable/strong)", () => {
    const res = evaluatePasswordStrength("P@ssw0rd1");
    assert.ok(res.bits < 28, `Expected < 28 bits for P@ssw0rd1, got ${res.bits}`);
    assert.equal(strengthFromBits(res.bits).label, "Very guessable");
});

test("rates Summer2026! as very guessable (not strong)", () => {
    const res = evaluatePasswordStrength("Summer2026!");
    assert.ok(res.bits < 28, `Expected < 28 bits for Summer2026!, got ${res.bits}`);
    assert.equal(strengthFromBits(res.bits).label, "Very guessable");
});

test("rates keyboard walks and word+year templates as weak/very guessable", () => {
    for (const pw of ["Qwerty123!", "Winter2026!", "Coffee2026!", "password123"]) {
        const res = evaluatePasswordStrength(pw);
        assert.ok(res.bits < 35, `Expected < 35 bits for ${pw}, got ${res.bits}`);
    }
});

test("rates multi-word passphrase realistically", () => {
    const res = evaluatePasswordStrength("correct horse battery staple");
    assert.ok(res.bits >= 45 && res.bits <= 60, `Expected 45..60 bits, got ${res.bits}`);
});

test("rates long random passwords as very strong", () => {
    const res = evaluatePasswordStrength("k9#Tm2!vQ8$pL4@xR7");
    assert.ok(res.bits >= 90, `Expected >= 90 bits, got ${res.bits}`);
    assert.equal(strengthFromBits(res.bits).label, "Very strong");
});
