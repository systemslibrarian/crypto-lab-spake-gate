import './style.css'
import { el, section } from './ui/dom.ts'
import { buildKatPanel } from './ui/kat.ts'
import { buildGoodDayPanel } from './ui/goodday.ts'
import { buildMaskAnimation } from './ui/maskAnim.ts'
import { buildConstantsPanel } from './ui/constants.ts'
import { buildCompromisePanel } from './ui/compromise.ts'
import { buildComparison } from './ui/comparison.ts'
import { buildMatterPanel } from './ui/matter.ts'
import { mountSpakeChallenge } from './student-challenge.ts'

const app = document.getElementById('app')!

// ---------------------------------------------------------------------------
// Standardized hero (§3.1): title / spec-subtitle / description on the left,
// "Why it matters" box to the side. Exactly one <h1> on the page.
// ---------------------------------------------------------------------------
const hero = el('header', { class: 'cl-hero' }, [
  el('div', { class: 'cl-hero-main' }, [
    el('h1', { class: 'cl-hero-title', text: 'SPAKE Gate' }),
    el('p', { class: 'cl-hero-sub', text: 'SPAKE2 & SPAKE2+ · RFC 9382 · RFC 9383' }),
    el('p', {
      class: 'cl-hero-desc',
      text: 'Runs real SPAKE2 and SPAKE2+ over P-256 on one password, then steals both server databases so you can watch exactly what a balanced leak hands over versus an augmented one.',
    }),
  ]),
  el('aside', { class: 'cl-hero-why', 'aria-label': 'Why it matters' }, [
    el('span', { class: 'cl-hero-why-label', text: 'WHY IT MATTERS' }),
    el('p', {
      class: 'cl-hero-why-text',
      text: 'The two server records expose different roles. A stolen SPAKE2 record can authenticate as either party. A stolen SPAKE2+ record exposes the server role and allows offline password guesses aimed at the client role.',
    }),
  ]),
])

const callout = el('aside', { class: 'challenge-callout', 'aria-label': 'Student challenge' }, [
  el('a', { href: '#challenge', text: '🎯 Challenge — write your own attack in Python and measure it →' }),
])

// ---------------------------------------------------------------------------
// Plain-language on-ramp (§2): what is this / why it matters, zero math.
// ---------------------------------------------------------------------------
const intro = el('section', { id: 'intro', class: 'card intro-card', 'aria-labelledby': 'intro-h' }, [
  el('h2', { id: 'intro-h', class: 'section-title', text: 'What is a PAKE, and why two flavors?' }),
  el('p', { class: 'lead' }, [
    el('span', {
      text: 'A ',
    }),
    el('strong', { text: 'PAKE' }),
    el('span', {
      text: ' (Password-Authenticated Key Exchange) lets two parties establish an authenticated shared key without sending the password. A passive recording of an honest exchange does not give the observer a way to check password guesses offline. ',
    }),
  ]),
  el('p', {
    text: 'In balanced SPAKE2, both sides use the same password-derived value w. In augmented SPAKE2+, the client uses the password and the server uses its own registration record. That record does not directly supply the credentials for the client role. In each honest exchange the two participants agree on one key. Compare the SPAKE2 key with the SPAKE2+ key below: the selected profiles derive different lengths and values.',
  }),
  el('div', { class: 'jargon' }, [
    jargon('Balanced', 'Both parties hold the same secret (here, the scalar w). SPAKE2 is balanced.'),
    jargon('Augmented', 'In SPAKE2+, the server stores a registration record containing the secret scalar w0 and the point L. The client also derives w1 from the password.'),
    jargon('w / w0 / w1', 'Scalars derived from the password. SPAKE2 uses one (w). SPAKE2+ splits into w0 (server + client) and w1 (client only).'),
    jargon('Offline dictionary attack', 'Guessing passwords locally against a stolen verifier, as fast as your hardware allows — no server involved.'),
  ]),
])

function jargon(term: string, def: string): HTMLElement {
  return el('div', { class: 'jargon-item' }, [
    el('dfn', { class: 'jargon-term', text: term }),
    el('span', { class: 'jargon-def', text: def }),
  ])
}

// honest-scoping banner (§0.2)
const scoping = el('section', { id: 'scope', class: 'card scoping-card', 'aria-labelledby': 'scope-h' }, [
  el('h2', { id: 'scope-h', class: 'section-title', text: 'Honest scope' }),
  el('ul', { class: 'scoping-list', role: 'list' }, [
    el('li', { role: 'listitem', html: '<strong>Real crypto.</strong> SPAKE2 and SPAKE2+ are implemented here over P-256 using @noble/curves. The package declares the ^2.4.0 range, and the lockfile selects the exact version used for the build. The library records an audit at version 2.3.0, in Aug 2026, by Trail of Bits. The panel below checks one share and one confirmation MAC from each RFC example.' }),
    el('li', { role: 'listitem', html: '<strong>Classroom use.</strong> The honest exchanges run in this browser tab and keep their values in page memory. The page saves a dark-theme value in browser storage. A successful copy places the selected value on your clipboard.' }),
    el('li', { role: 'listitem', html: '<strong>What’s simplified.</strong> The honest walkthrough uses a fixed teaching salt and 2,000 PBKDF2-HMAC-SHA-256 iterations. Each protocol profile sets its own salt and iteration requirements. For example, Matter Core 1.3 specifies a random salt per device and allows 1,000–100,000 iterations.' }),
    el('li', { role: 'listitem', html: '<strong>What it does NOT prove.</strong> It does not prove SPAKE2+ (or OPAQUE) makes leaks harmless — a weak password still falls to offline guessing. Augmentation buys work, not immunity.' }),
  ]),
])
scoping.append(buildKatPanel())

// section builders
const goodday = section(
  'goodday',
  'An honest exchange with each protocol',
  'Both examples use the same fixed classroom password. Choose Compute a fresh exchange to compare the two shares, two confirmation MACs and derived key for each protocol.',
)
goodday.body.append(buildGoodDayPanel())

const mask = section(
  'mask',
  'The M / N mask, stepped',
  'Step through how SPAKE2 masks a Diffie–Hellman share with a password-derived point and how the peer removes that mask locally.',
)
mask.root.tabIndex = -1
mask.body.append(buildMaskAnimation())

const constants = section(
  'constants',
  'Why M and N are nothing-up-my-sleeve',
  'The mask uses two fixed public points. Compare their origin, what the page validates, and how the two protocol profiles use them.',
)
constants.root.tabIndex = -1
constants.body.append(buildConstantsPanel())

const compromise = section(
  'compromise',
  'The bad day: steal the database',
  'Compare attempts to impersonate the client after each server record is exposed. The SPAKE2+ record can also be used as the server, a separate consequence from the client-side test shown here.',
)
compromise.body.append(buildCompromisePanel())

const comparison = section(
  'comparison',
  'SPAKE2 vs SPAKE2+ vs OPAQUE',
  'Three PAKEs, three answers to “what does the server keep, and what breaks when it leaks?”',
)
comparison.body.append(buildComparison())

const matter = section(
  'matter',
  'Where SPAKE2+ appears in Matter commissioning',
  'Matter’s PASE step uses the setup passcode carried in an onboarding code.',
)
matter.root.tabIndex = -1
matter.body.append(buildMatterPanel())

const main = el('main', { class: 'content' }, [
  intro,
  scoping,
  goodday.root,
  mask.root,
  constants.root,
  compromise.root,
  comparison.root,
  matter.root,
])

// ---------------------------------------------------------------------------
// Exhibit strip (the shared page layout): a jump menu to the five exhibits, in
// the README's numbering and under their own headings, then the Challenge. The
// intro, the honest scope and the honest exchange above them are not numbered.
// ---------------------------------------------------------------------------
const stripTargets: Array<[string, string]> = [
  ...[mask, constants, compromise, comparison, matter].map(
    (s): [string, string] => [s.root.id, s.root.querySelector('h2')!.textContent ?? ''],
  ),
  ['challenge', 'Challenge'],
]
const strip = el('nav', { class: 'exhibit-strip', 'aria-label': 'Exhibits' }, [
  el(
    'ol',
    { role: 'list' },
    stripTargets.map(([id, title], i) =>
      el('li', {}, [
        el('a', { class: 'exhibit-strip-item', href: `#${id}` }, [
          el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true', text: String(i + 1).padStart(2, '0') }),
          ` ${title}`,
        ]),
      ]),
    ),
  ),
])

app.append(hero, callout, strip, main)

// The Challenge stands after <main>, in index.html. It is mounted last, when the page has its final height.
const challenge = document.getElementById('challenge')
if (challenge) {
  mountSpakeChallenge(challenge)

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`)
    challenge.scrollIntoView({ block: 'start' })
  }
  openOldLinks()
  window.addEventListener('hashchange', openOldLinks)
}

// The exhibits did not exist yet when the browser read a link such as #compromise, so go to the exhibit now.
const linked = stripTargets.find(([id]) => id !== 'challenge' && `#${id}` === location.hash)
if (linked) document.getElementById(linked[0])?.scrollIntoView({ block: 'start' })

// Mark the strip link of the part being read: a part is current once its top reaches the line just under the sticky
// top bar. Above the first exhibit, the mark stays on the part that was read last.
const stripLinks = Array.from(strip.querySelectorAll<HTMLAnchorElement>('a.exhibit-strip-item'))
const markCurrent = (): void => {
  let current = -1
  stripTargets.forEach(([id], i) => {
    const target = document.getElementById(id)
    if (target && target.getBoundingClientRect().top <= 100) current = i
  })
  if (current < 0) return
  stripLinks.forEach((link, i) => {
    if (i === current) link.setAttribute('aria-current', 'true')
    else link.removeAttribute('aria-current')
  })
}
markCurrent()
window.addEventListener('scroll', markCurrent, { passive: true })
