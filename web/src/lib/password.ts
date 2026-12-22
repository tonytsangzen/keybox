const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!@#%^*-_=+';
const ALPHABET = UPPER + LOWER + DIGITS + SYMBOLS;

function randBelow(bound: number): number {
  const limit = 256 - (256 % bound);
  const buf = new Uint8Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % bound;
  }
}

/** Mirrors the backend policy: 24 characters in six groups of four. */
export function generateStrongPassword(): string {
  const chars: string[] = [
    UPPER[randBelow(UPPER.length)],
    LOWER[randBelow(LOWER.length)],
    DIGITS[randBelow(DIGITS.length)],
    SYMBOLS[randBelow(SYMBOLS.length)],
  ];
  while (chars.length < 24) chars.push(ALPHABET[randBelow(ALPHABET.length)]);
  for (let i = chars.length - 1; i > 0; --i) {
    const j = randBelow(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  const groups: string[] = [];
  for (let i = 0; i < chars.length; i += 4) groups.push(chars.slice(i, i + 4).join(''));
  return groups.join('-');
}

export function passwordStrength(password: string): { score: 0 | 1 | 2 | 3 | 4; label: string } {
  if (!password) return { score: 0, label: '未输入' };
  let score = 0;
  if (password.length >= 12) score += 1;
  if (password.length >= 16) score += 1;
  if (/[A-Za-z]/.test(password) && /[0-9]/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password) && password.length >= 12) score += 1;
  if (password.length < 12) score = Math.min(score, 1);
  const labels = ['很弱', '较弱', '一般', '较强', '很强'] as const;
  const clamped = Math.min(4, Math.max(0, score)) as 0 | 1 | 2 | 3 | 4;
  return { score: clamped, label: labels[clamped] };
}
