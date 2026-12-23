// THE HEADLINE MECHANISM (§2 "show, don't tell"): the M/N mask, stepped.
//
// SPAKE2's whole trick in one panel: blind a real Diffie–Hellman share by adding
// w·M, where w comes from the password. This panel shows one public share.
// The peer, knowing w, subtracts the mask and computes the shared point.
//
// VISUAL HONESTY (§2): P-256 lives in a 256-bit field and cannot be drawn as a
// smooth 2-D curve. So the map below is labeled a SCHEMATIC: each real point is
// placed at a position DERIVED FROM ITS ACTUAL ENCODING (a hash → x,y). Equal
// points land in the same spot; the masked point lands somewhere unpredictable.
// The hex beside every node is the real, computed P-256 value — no faking.

import { el, hexChip } from './dom.ts'
import { spake2Run, type Spake2Result } from '../spake/spake2.ts'
import { deriveSpake2W, DEMO_PBKDF2_ITERS } from '../spake/password.ts'
import {
  randomScalar,
  encodePoint,
  bytesToHex,
  type Point,
} from '../spake/group.ts'

const VB = 320 // svg viewbox size

// The mask scalar w really is a PBKDF2 image of a password, because step 2's
// text says so. It is FIXED across re-rolls — a password does not change when
// you start a new session; only the ephemerals x and y do.
const DEMO_PASSWORD = 'correct-horse-battery-staple'
let cachedW: bigint | null = null
function maskScalar(): bigint {
  if (cachedW === null) {
    cachedW = deriveSpake2W(
      DEMO_PASSWORD,
      'client',
      'server',
      'mask-panel-salt',
      DEMO_PBKDF2_ITERS,
    )
  }
  return cachedW
}

interface Step {
  title: string
  body: string
  show: Set<'X' | 'maskA' | 'pA' | 'recovered' | 'observer' | 'K'>
  observer: boolean
}

const STEPS: Step[] = [
  {
    title: 'Alice computes a real Diffie–Hellman share',
    body:
      'She picks a fresh secret scalar x and computes X = x·P on the real P-256 curve. This is an ordinary DH share — no password involved yet.',
    show: new Set(['X']),
    observer: false,
  },
  {
    title: 'She blinds it with the password',
    body:
      'This example gives PBKDF2-HMAC-SHA-256 three length-prefixed UTF-8 fields for the classroom password, client identity and server identity. It uses the fixed teaching salt “mask-panel-salt” and 2,000 iterations. The 48 output bytes are interpreted as an integer and reduced modulo the group order to get w. Alice adds the mask w·M to her share: pA = X + w·M on P-256.',
    show: new Set(['X', 'maskA', 'pA']),
    observer: false,
  },
  {
    title: 'Alice sends her masked share pA',
    body:
      'This step shows one message, pA. The password-derived mask shifts X by a fixed group element. This demo samples a nonzero secret scalar, so the shifted share is not exactly uniform over all curve points. Password protection depends on the full protocol and its assumptions.',
    show: new Set(['pA']),
    observer: true,
  },
  {
    title: 'Bob, who also knows w, unmasks it',
    body:
      'Bob subtracts the mask: pA − w·M = X. The blinding vanishes for anyone holding w, and Bob recovers Alice’s true DH share.',
    show: new Set(['pA', 'maskA', 'recovered']),
    observer: false,
  },
  {
    title: 'Both sides compute the same shared point',
    body:
      'Each side finishes the Diffie–Hellman and derives the same shared point K — computed independently and compared byte-for-byte below.',
    show: new Set(['X', 'K']),
    observer: false,
  },
]

/** Deterministic 2-D position for a real point, from its encoding. */
function place(pt: Point): { x: number; y: number } {
  const enc = encodePoint(pt)
  // FNV-ish fold of the encoding into two coordinates.
  let a = 2166136261 >>> 0
  let b = 1099511628211 & 0xffffffff
  for (let i = 0; i < enc.length; i++) {
    a = (a ^ enc[i]) >>> 0
    a = (a * 16777619) >>> 0
    b = (b ^ enc[enc.length - 1 - i]) >>> 0
    b = (b * 16777619) >>> 0
  }
  const pad = 46
  const span = VB - pad * 2
  return { x: pad + (a % span), y: pad + (b % span) }
}

function node(
  pt: Point,
  cls: string,
  label: string,
): SVGGElement {
  const p = place(pt)
  const g = document.createElementNS('http://www.w3.org/2000/svg', 'g')
  g.setAttribute('class', `pt ${cls}`)
  const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle')
  c.setAttribute('cx', String(p.x))
  c.setAttribute('cy', String(p.y))
  c.setAttribute('r', '9')
  const t = document.createElementNS('http://www.w3.org/2000/svg', 'text')
  t.setAttribute('x', String(p.x))
  t.setAttribute('y', String(p.y - 14))
  t.setAttribute('text-anchor', 'middle')
  t.setAttribute('class', 'pt-label')
  t.textContent = label
  g.append(c, t)
  return g
}

export function buildMaskAnimation(): HTMLElement {
  let run: Spake2Result | null = null
  let stepIdx = 0

  function fresh(): Spake2Result {
    return spake2Run({
      idA: 'client',
      idB: 'server',
      w: maskScalar(),
      x: randomScalar(),
      y: randomScalar(),
    })
  }

  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('viewBox', `0 0 ${VB} ${VB}`)
  svg.setAttribute('class', 'mask-svg')
  svg.setAttribute('role', 'img')

  const observerBox = el('div', {
    class: 'observer-box',
    role: 'status',
    'aria-live': 'polite',
  })
  const stepTitle = el('h3', { class: 'step-title' })
  const stepBody = el('p', { class: 'step-body' })
  const hexRows = el('div', { class: 'hex-rows' })
  const kCompare = el('div', {
    class: 'k-compare',
    role: 'status',
    'aria-live': 'polite',
  })

  // NOT aria-hidden. "Step 3 of 5" is the only place this walkthrough states how
  // many steps there are: the step title carries the position ("3 · …") but
  // never the total, and the Back/Next buttons only reveal the ends by going
  // disabled. Hiding it from the accessibility tree removed real information
  // rather than a decorative glyph.
  const counter = el('span', { class: 'step-counter' })
  const stepStatus = el('span', {
    class: 'sr-only step-announcement',
    role: 'status',
    'aria-atomic': 'true',
  })
  const prev = el('button', { class: 'btn', type: 'button', text: '‹ Back' })
  const next = el('button', { class: 'btn btn-primary', type: 'button', text: 'Next ›' })
  const restart = el('button', { class: 'btn', type: 'button', text: '↺ Start over' })
  const reroll = el('button', {
    class: 'btn',
    type: 'button',
    text: '↻ Fresh ephemerals (x, y)',
  })

  const sampleStatus = el('p', { class: 'scope-note', role: 'status', 'aria-live': 'polite' })
  const copyStatus = el('p', {
    class: 'sr-only', role: 'status', 'aria-label': 'Point copy', 'aria-atomic': 'true',
  })

  function render(): void {
    copyStatus.textContent = ''
    svg.textContent = ''
    svg.setAttribute('aria-hidden', String(run === null))
    restart.disabled = run === null
    if (run === null) {
      stepTitle.textContent = 'No current sample'
      stepBody.textContent = ''
      observerBox.textContent = ''
      observerBox.hidden = true
      hexRows.textContent = ''
      kCompare.textContent = ''
      counter.textContent = ''
      stepStatus.textContent = ''
      prev.disabled = true
      next.disabled = true
      return
    }
    const step = STEPS[stepIdx]

    // schematic curve backdrop (explicitly labeled illustrative)
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path')
    path.setAttribute(
      'd',
      `M 20 ${VB - 40} C ${VB * 0.3} ${VB * 0.1}, ${VB * 0.7} ${VB * 1.0}, ${VB - 20} 40`,
    )
    path.setAttribute('class', 'curve-hint')
    svg.append(path)

    const svgTitle = document.createElementNS(
      'http://www.w3.org/2000/svg',
      'title',
    )
    svgTitle.textContent =
      'Schematic map of real P-256 points (positions are a hash of each point’s encoding, not curve geometry).'
    svg.append(svgTitle)

    const drawMaskVector = (from: Point, to: Point, cls: string) => {
      const a = place(from)
      const b = place(to)
      const line = document.createElementNS(
        'http://www.w3.org/2000/svg',
        'line',
      )
      line.setAttribute('x1', String(a.x))
      line.setAttribute('y1', String(a.y))
      line.setAttribute('x2', String(b.x))
      line.setAttribute('y2', String(b.y))
      line.setAttribute('class', `mask-vec ${cls}`)
      line.setAttribute('marker-end', 'url(#arrow)')
      svg.append(line)
    }

    // arrow marker
    const defs = document.createElementNS('http://www.w3.org/2000/svg', 'defs')
    defs.innerHTML =
      '<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0 L10 5 L0 10 z" fill="currentColor"/></marker>'
    svg.append(defs)

    const s = step.show
    if (s.has('recovered')) {
      // Unmask: the arrow points from the masked point BACK to the recovered share.
      drawMaskVector(run.pA, run.X, 'undo')
    } else if (s.has('maskA') && s.has('pA')) {
      // Mask: the arrow points from the raw share to the masked point.
      drawMaskVector(run.X, run.pA, 'add')
    }
    if (s.has('X')) svg.append(node(run.X, 'x', 'X = x·P'))
    if (s.has('pA')) svg.append(node(run.pA, 'pa', 'pA = X + w·M'))
    if (s.has('recovered')) svg.append(node(run.X, 'x recovered', 'recovered X'))
    if (s.has('K')) svg.append(node(run.K, 'k', 'K (shared)'))

    const progress = `Step ${stepIdx + 1} of ${STEPS.length}`
    stepTitle.textContent = `${stepIdx + 1} · ${step.title}`
    stepBody.textContent = step.body
    counter.textContent = progress
    stepStatus.textContent = `${progress}. ${step.title}.`

    // observer view
    observerBox.textContent = ''
    if (step.observer) {
      observerBox.append(
        el('span', { class: 'observer-tag', text: '👁 OBSERVER’S VIEW' }),
        el('p', {
          class: 'observer-text',
          text: 'Public share shown at this step:',
        }),
        hexChip(bytesToHex(encodePoint(run.pA)), 'pA on the wire', copyStatus),
        el('p', {
          class: 'observer-note',
          text: 'The scalar x, the mask scalar w and the password are absent from this message. The full exchange also sends Bob’s share and confirmation messages.',
        }),
      )
      observerBox.hidden = false
    } else {
      observerBox.hidden = true
    }

    // hex rows for the current step
    hexRows.textContent = ''
    const rows: [string, string][] = []
    if (s.has('X')) rows.push(['X = x·P', bytesToHex(encodePoint(run.X))])
    if (s.has('maskA')) rows.push(['w·M (mask)', bytesToHex(encodePoint(run.maskA))])
    if (s.has('pA')) rows.push(['pA = X + w·M', bytesToHex(encodePoint(run.pA))])
    if (s.has('recovered'))
      rows.push(['pA − w·M', bytesToHex(encodePoint(run.pA.subtract(run.maskA)))])
    for (const [label, hex] of rows) {
      hexRows.append(
        el('div', { class: 'hex-row' }, [
          el('span', { class: 'hex-label', text: label }),
          hexChip(hex, label, copyStatus),
        ]),
      )
    }

    // K comparison (compute-both-sides-and-compare)
    kCompare.textContent = ''
    if (s.has('K')) {
      const alice = bytesToHex(encodePoint(run.K))
      const bob = bytesToHex(encodePoint(run.Kverifier))
      const match = alice === bob
      kCompare.append(
        el('div', { class: 'k-row' }, [
          el('span', { class: 'k-side', text: 'Alice’s K' }),
          hexChip(alice, 'Alice K', copyStatus),
        ]),
        el('div', { class: 'k-row' }, [
          el('span', { class: 'k-side', text: 'Bob’s K' }),
          hexChip(bob, 'Bob K', copyStatus),
        ]),
        el('div', { class: `k-verdict ${match ? 'ok' : 'bad'}` }, [
          el('span', { class: 'k-icon', 'aria-hidden': 'true', text: match ? '✓' : '✗' }),
          el('span', {
            text: match
              ? 'Byte-for-byte equal — both sides computed the same shared point K. A session key is derived later from the transcript.'
              : 'Mismatch — the computed points differ.',
          }),
        ]),
      )
    }

    prev.toggleAttribute('disabled', stepIdx === 0)
    next.toggleAttribute('disabled', stepIdx === STEPS.length - 1)
  }

  prev.addEventListener('click', () => {
    if (stepIdx > 0) stepIdx--
    render()
    if (prev.disabled) next.focus()
  })
  next.addEventListener('click', () => {
    if (stepIdx < STEPS.length - 1) stepIdx++
    render()
    if (next.disabled) prev.focus()
  })
  restart.addEventListener('click', () => {
    stepIdx = 0
    render()
  })
  function createSample(): void {
    try {
      run = fresh()
      sampleStatus.textContent = ''
    } catch {
      run = null
      sampleStatus.textContent = 'No new mask sample was created. Use Fresh ephemerals to try again.'
    }
    stepIdx = 0
    render()
  }
  reroll.addEventListener('click', createSample)

  const wrap = el('div', { class: 'mask-anim' }, [
    el('div', { class: 'mask-grid' }, [
      el('div', { class: 'mask-visual' }, [
        svg,
        el('p', {
          class: 'schematic-label',
          text: 'Schematic — positions are a hash of each real P-256 point, not curve geometry. The hex values are the true computed points.',
        }),
        observerBox,
      ]),
      el('div', { class: 'mask-explain' }, [
        stepTitle,
        stepBody,
        hexRows,
        kCompare,
      ]),
    ]),
    el('div', { class: 'stepper-controls' }, [
      prev,
      counter,
      next,
      el('span', { class: 'spacer' }),
      restart,
      reroll,
    ]),
    stepStatus,
    sampleStatus,
    copyStatus,
  ])

  createSample()
  return wrap
}
