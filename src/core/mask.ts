// Replaces what may be a secret in a text that is about to be shown. Pure, and stable when applied twice.

const HIDDEN = '***';
const SECRET_KEY = '(?:auth|authtoken|password|passwd|token|otp|secret)';
const SECRET_PAIR = new RegExp(`([\\w/.:@-]*${SECRET_KEY})=("[^"]*"|'[^']*'|\\S*)`, 'gi');
const SCHEME_PAIR = /\b(bearer|basic)\s+[^\s"']+/gi;
// Everything up to the last `@` of the authority: a password may itself hold an `@`. The scheme may be missing
// (`//user:pass@host`) or mistyped (`https:/user:pass@host`).
const USERINFO = /(\b[a-z][a-z0-9+.-]*:[\\/]+|\/\/)[^/\s?#]*@/gi;
// The same when the password holds an unescaped `/`, `?` or `#`: a colon of the authority is not followed by a port, or the
// text behind the last `@` reads as a host name. `host:4873/@scope/name` and `host/name@1.0.0` are no credentials.
const SLASHED_USERINFO = new RegExp([
    '(\\b[a-z][a-z0-9+.-]*:[\\\\/]+|\\/\\/)',
    '(?:(?!\\[)[^/\\s]*:(?!\\d+(?:[/?#\\s]|$))\\S*@',
    '|(?:[^/\\s:]*:\\d+|[^/\\s:.]+)[/?#]\\S*@(?=(?:[\\w-]+\\.)+[a-z]{2,}\\b|localhost\\b|\\[))',
].join(''), 'gi');
// `user:pass@host` without a scheme; these words are protocols, not user names.
const BARE_USERINFO = new RegExp([
    '(^|[^\\w.+~%/-])',
    '(?!(?:npm|workspace|jsr|catalog|link|file|github|gitlab|bitbucket|gist):)',
    '[\\w.+~%-]+:(?![\\\\/]{2}|[\\\\/]*\\*{3}@|@[\\w.-]+/[\\w.-]+@[\\d^~*])(?:(?!:\\/\\/)[^\\s"\'])+@(?=[\\w[])',
].join(''), 'gi');
// `github:<token>@owner/repo`: no such shorthand takes a user.
const HOSTED_USERINFO = /\b(github|gitlab|bitbucket|gist):[^\s"']*@/gi;
// Query strings carry signatures and tokens.
const QUERY = /((?:\b[a-z][a-z0-9+.-]*:)?\/\/[^\s?#]*)\?[^\s#]*/gi;
const BARE_QUERY = /\?(?=[^\s#]*=)[^\s#]*/g;
// A fragment names a git ref, which may be a private branch or carry a token; a commit hash is kept.
const FRAGMENT = /(?<=[^\s#])#(\S*?)(?=["'),;\]]*(?:\s|$))/g;
const COMMIT = /^[0-9a-f]{7,64}$/;
const BARE_TOKEN = /\b(?:(?:npm|gh[pousr])_[A-Za-z0-9]{20,}\b|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})/g;

export function mask(text: string): string {
    return text
        .replace(SLASHED_USERINFO, `$1${HIDDEN}@`)
        .replace(USERINFO, `$1${HIDDEN}@`)
        .replace(HOSTED_USERINFO, `$1:${HIDDEN}@`)
        .replace(BARE_USERINFO, `$1${HIDDEN}@`)
        .replace(QUERY, `$1?${HIDDEN}`)
        .replace(BARE_QUERY, `?${HIDDEN}`)
        .replace(FRAGMENT, (all, ref: string) => (COMMIT.test(ref) ? all : `#${HIDDEN}`))
        .replace(SCHEME_PAIR, `$1 ${HIDDEN}`)
        .replace(SECRET_PAIR, `$1=${HIDDEN}`)
        .replace(BARE_TOKEN, HIDDEN);
}
