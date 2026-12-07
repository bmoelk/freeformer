/**
 * FreeFormer Disposable Email Domains & Suspicious TLDs
 */

export const DISPOSABLE_EMAIL_DOMAINS = new Set([
  '10minutemail.com',
  '10minutemail.net',
  '20minutemail.com',
  'burnermail.io',
  'dispostable.com',
  'dropmail.me',
  'fakeinbox.com',
  'fakemailgenerator.com',
  'generator.email',
  'getairmail.com',
  'guerrillamail.biz',
  'guerrillamail.com',
  'guerrillamail.de',
  'guerrillamail.net',
  'guerrillamail.org',
  'inboxkitten.com',
  'mailcatch.com',
  'maildrop.cc',
  'mailinator.com',
  'mailnesia.com',
  'mohmal.com',
  'nada.ltd',
  'sharklasers.com',
  'spam4.me',
  'spambox.us',
  'temp-mail.org',
  'tempail.com',
  'tempmail.com',
  'tempmail.net',
  'throwawaymail.com',
  'trashmail.com',
  'trashmail.net',
  'yopmail.com',
  'yopmail.fr',
  'yopmail.net',
  'crazymailing.com',
  'mailpoof.com',
  'mytemp.email',
]);

export type SuspiciousTldGroup = 'default' | 'dropship';

export const SUSPICIOUS_TLD_GROUPS: Record<SuspiciousTldGroup, readonly string[]> = {
  default: [
    'ru',
    'top',
    'xyz',
    'buzz',
    'click',
    'surf',
    'work',
    'link',
    'gq',
    'cf',
    'ml',
    'tk',
    'ga',
  ],
  dropship: [
    'store',
    'shop',
    'online',
    'site',
    'icu',
    'cfd',
    'sbs',
  ],
};

export const ALL_SUSPICIOUS_TLD_GROUPS: readonly SuspiciousTldGroup[] = [
  'default',
  'dropship',
] as const;

export const SUSPICIOUS_TLDS = new Set([
  ...SUSPICIOUS_TLD_GROUPS.default,
  ...SUSPICIOUS_TLD_GROUPS.dropship,
]);

/**
 * Resolves a composable suspicious TLD configuration into a Set of lowercase TLDs (without leading dots).
 * Supports:
 * - Empty / undefined -> default + dropship groups
 * - 'all' / '*' -> all built-in TLD groups
 * - 'none' -> empty set (disables suspicious TLD checks)
 * - Named groups: 'default', 'dropship'
 * - Custom individual TLDs: e.g. 'store', '.biz'
 * - Negations/exclusions: e.g. 'all,-shop,-store'
 */
export function resolveSuspiciousTlds(input?: string | string[]): Set<string> {
  if (!input) {
    return new Set(SUSPICIOUS_TLDS);
  }

  const rawList: string[] = Array.isArray(input)
    ? input
    : typeof input === 'string'
    ? input.split(',').map((s) => s.trim().toLowerCase())
    : [];

  const tokens = rawList.map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (tokens.length === 0) {
    return new Set(SUSPICIOUS_TLDS);
  }

  if (tokens.some((t) => t === 'none')) {
    return new Set();
  }

  const result = new Set<string>();
  const exclusions = new Set<string>();

  for (const token of tokens) {
    if (token.startsWith('-')) {
      const target = token.slice(1).replace(/^\.+/, '');
      if (!target) continue;
      if (target in SUSPICIOUS_TLD_GROUPS) {
        for (const tld of SUSPICIOUS_TLD_GROUPS[target as SuspiciousTldGroup]) {
          exclusions.add(tld);
        }
      } else {
        exclusions.add(target);
      }
      continue;
    }

    if (token === 'all' || token === '*') {
      for (const group of ALL_SUSPICIOUS_TLD_GROUPS) {
        for (const tld of SUSPICIOUS_TLD_GROUPS[group]) {
          result.add(tld);
        }
      }
      continue;
    }

    if (token in SUSPICIOUS_TLD_GROUPS) {
      for (const tld of SUSPICIOUS_TLD_GROUPS[token as SuspiciousTldGroup]) {
        result.add(tld);
      }
      continue;
    }

    const cleanedTld = token.replace(/^\.+/, '');
    if (cleanedTld) {
      result.add(cleanedTld);
    }
  }

  for (const excluded of exclusions) {
    result.delete(excluded);
  }

  return result;
}

/**
 * Check if domain or email address uses a disposable domain
 */
export function isDisposableEmail(email: string): boolean {
  if (!email || !email.includes('@')) return false;
  const domain = email.split('@').pop()?.trim().toLowerCase();
  if (!domain) return false;
  return DISPOSABLE_EMAIL_DOMAINS.has(domain);
}

/**
 * Check if domain uses a high-abuse / suspicious TLD
 */
export function hasSuspiciousTld(
  emailOrUrl: string,
  activeTlds: Set<string> = SUSPICIOUS_TLDS
): boolean {
  if (!emailOrUrl || activeTlds.size === 0) return false;
  const cleaned = emailOrUrl.toLowerCase().trim();
  let domain = cleaned;

  if (cleaned.includes('@')) {
    domain = cleaned.split('@').pop() || '';
  } else if (cleaned.startsWith('http://') || cleaned.startsWith('https://')) {
    try {
      domain = new URL(cleaned).hostname;
    } catch {
      // ignore
    }
  }

  const parts = domain.split('.');
  if (parts.length < 2) return false;
  const tld = parts[parts.length - 1];
  return activeTlds.has(tld);
}
