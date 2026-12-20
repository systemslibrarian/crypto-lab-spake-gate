// Compare two honest exchanges using the same password and fresh randomness.

import { el, hexChip } from './dom.ts'
import { spake2Run } from '../spake/spake2.ts'
import { spake2PlusRun } from '../spake/spake2plus.ts'
import {
  deriveSpake2W,
  deriveSpake2PlusHalves,
  DEMO_PBKDF2_ITERS,
} from '../spake/password.ts'
import {
  randomScalar,
  encodePoint,
  bytesToHex,
  bytesEqual,
  type Point,
} from '../spake/group.ts'

const PW = 'correct-horse-battery-staple'
const ID_CLIENT = 'client'
const ID_SERVER = 'server'
const SALT = 'good-day-salt'
const CONTEXT = 'crypto-lab-spake-gate honest handshake'

function wireRow(label: string, bytes: Uint8Array, hint: string, copyStatus: HTMLElement): HTMLElement {
  return el('div', { class: 'wire-row' }, [
    el('div', { class: 'wire-head' }, [
      el('span', { class: 'wire-label', text: label }),
      el('span', { class: 'wire-size', text: `${bytes.length} bytes` }),
    ]),
    hexChip(bytesToHex(bytes), label, copyStatus),
    el('span', { class: 'wire-hint', text: hint }),
  ])
}

function agreeVerdict(agree: boolean, text: string): HTMLElement {
  return el('div', { class: `agree ${agree ? 'ok' : 'bad'}` }, [
    el('span', { class: 'agree-icon', 'aria-hidden': 'true', text: agree ? '✓' : '✗' }),
    el('span', { text: agree ? text : 'The peers derived different points. Key agreement failed.' }),
  ])
}

function transcriptDetails(summary: string, tt: Uint8Array, schedule: [string, Uint8Array][], copyStatus: HTMLElement): HTMLElement {
  return el('details', { class: 'expert-details' }, [
    el('summary', { text: summary }),
    el('div', { class: 'expert-body' }, [
      el('p', { text: 'This teaching view reconstructs participant-local key derivation and includes shared and password-derived inputs. The wire shares and confirmation messages are listed separately above.' }),
      el('div', { class: 'expert-field' }, [
        el('span', { class: 'expert-label', text: `Private key-derivation transcript TT (${tt.length} bytes, 8-byte little-endian length prefixes)` }),
        el('div', {
          class: 'tt-dump',
          role: 'region',
          'aria-label': `${summary} transcript bytes`,
          tabindex: '0',
        }, [el('code', { text: bytesToHex(tt) })]),
      ]),
      ...schedule.map(([label, val]) =>
        el('div', { class: 'expert-field expert-kv' }, [
          el('span', { class: 'expert-label', text: label }),
          hexChip(bytesToHex(val), label, copyStatus),
        ]),
      ),
    ]),
  ])
}

export function buildGoodDayPanel(): HTMLElement {
  const root = el('div', { class: 'goodday' })

  const runBtn = el('button', {
    class: 'btn btn-primary',
    type: 'button',
    text: '▶ Compute a fresh exchange (both profiles)',
  })
  const columns = el('div', { class: 'goodday-grid' })
  const status = el('p', {
    class: 'scope-note',
    role: 'status',
    'aria-label': 'Exchange sample',
    'aria-atomic': 'true',
  })
  const copyStatus = el('p', { class: 'sr-only', role: 'status', 'aria-label': 'Value copy', 'aria-atomic': 'true' })
  const takeaway = el('div', { class: 'goodday-takeaway' })

  function renderExchanges(): void {
    // Same password, both protocols.
    const w = deriveSpake2W(PW, ID_CLIENT, ID_SERVER, SALT, DEMO_PBKDF2_ITERS)
    const { w0, w1 } = deriveSpake2PlusHalves(PW, ID_CLIENT, ID_SERVER, SALT, DEMO_PBKDF2_ITERS)

    const r2 = spake2Run({ idA: ID_CLIENT, idB: ID_SERVER, w, x: randomScalar(), y: randomScalar() })
    const r3 = spake2PlusRun({
      context: CONTEXT,
      idProver: ID_CLIENT,
      idVerifier: ID_SERVER,
      w0,
      w1,
      x: randomScalar(),
      y: randomScalar(),
    })

    const eq = (a: Point, b: Point) => bytesEqual(encodePoint(a), encodePoint(b))

    columns.append(
      el('div', { class: 'goodday-col' }, [
        el('h3', { class: 'col-title', text: 'SPAKE2 · balanced' }),
        el('p', { class: 'goodday-sub', text: 'Both sides hold w.' }),
        el('p', { class: 'goodday-sub', text: 'RFC 9382 §3.1 shows A sending cA first and B replying with cB. Here the client plays A and the server plays B.' }),
        el('div', { class: 'wire' }, [
          wireRow('client → server (pA)', encodePoint(r2.pA), 'masked DH share: x·P + w·M', copyStatus),
          wireRow('server → client (pB)', encodePoint(r2.pB), 'masked DH share: y·P + w·N', copyStatus),
          wireRow('client confirmation (cA)', r2.confirmA, 'computed with the client confirmation key', copyStatus),
          wireRow('server confirmation (cB)', r2.confirmB, 'computed with the server confirmation key', copyStatus),
        ]),
        agreeVerdict(eq(r2.K, r2.Kverifier), 'Both sides derived the same shared point K.'),
        el('div', { class: 'sess-key' }, [
          el('span', { class: 'sess-label', text: 'derived key Ke' }),
          hexChip(bytesToHex(r2.Ke), 'SPAKE2 session key', copyStatus),
        ]),
        transcriptDetails('Show SPAKE2 transcript & key schedule (RFC 9382 §3.3–§4)', r2.TT, [
          ['Hash(TT)', r2.hashTT],
          ['Ke ‖ Ka split → Ke', r2.Ke],
          ['Ka', r2.Ka],
          ['KcA (client confirm key)', r2.KcA],
          ['KcB (server confirm key)', r2.KcB],
        ], copyStatus),
      ]),
      el('div', { class: 'goodday-col' }, [
        el('h3', { class: 'col-title', text: 'SPAKE2+ · augmented' }),
        el('p', { class: 'goodday-sub', text: 'The client derives w0 and w1 from the classroom password. The verifier uses its registration record (w0, L).' }),
        el('p', { class: 'goodday-sub', text: 'RFC 9383 §3.3 has the verifier send confirmV first. The prover verifies it before sending confirmP.' }),
        el('div', { class: 'wire' }, [
          wireRow('client → server (shareP)', encodePoint(r3.shareP), 'masked DH share: x·P + w0·M', copyStatus),
          wireRow('server → client (shareV)', encodePoint(r3.shareV), 'masked DH share: y·P + w0·N', copyStatus),
          wireRow('server confirmation (confirmV)', r3.confirmV, 'in the protocol, the client verifies this before sending confirmP', copyStatus),
          wireRow('client confirmation (confirmP)', r3.confirmP, 'in the protocol, the server verifies this to complete confirmation', copyStatus),
        ]),
        agreeVerdict(
          eq(r3.Zprover, r3.Zverifier) && eq(r3.Vprover, r3.Vverifier),
          'Both sides agreed on Z and the augmentation element V.',
        ),
        el('div', { class: 'sess-key' }, [
          el('span', { class: 'sess-label', text: 'derived key K_shared' }),
          hexChip(bytesToHex(r3.Kshared), 'SPAKE2+ session key', copyStatus),
        ]),
        transcriptDetails('Show SPAKE2+ transcript & key schedule (RFC 9383 §3.3–§3.4)', r3.TT, [
          ['K_main = Hash(TT)', r3.Kmain],
          ['K_confirmP', r3.KconfirmP],
          ['K_confirmV', r3.KconfirmV],
          ['K_shared', r3.Kshared],
        ], copyStatus),
      ]),
    )

    takeaway.append(
      el('span', { class: 'takeaway-tag', text: 'COMPARE THE EXCHANGES' }),
      el('p', {
        text: `Each exchange has two 65-byte shares and two 32-byte confirmation MACs in this profile. The session key stays with the participants. SPAKE2 produces a ${r2.Ke.length}-byte Ke and SPAKE2+ produces a ${r3.Kshared.length}-byte K_shared. Run again to see the values change while the lengths stay the same.`,
      }),
    )
  }

  let openTranscripts: boolean[] = []
  let sampleNumber = 0

  function render(): void {
    sampleNumber++
    const transcripts = columns.querySelectorAll('details')
    if (transcripts.length > 0) {
      openTranscripts = Array.from(transcripts, details => details.open)
    }
    columns.replaceChildren()
    copyStatus.textContent = ''
    takeaway.replaceChildren()
    try {
      renderExchanges()
      columns.querySelectorAll('details').forEach((details, index) => {
        details.open = openTranscripts[index] ?? false
      })
      takeaway.hidden = false
      status.textContent = `Sample ${sampleNumber}: both classroom exchanges computed.`
    } catch {
      columns.replaceChildren()
      takeaway.hidden = true
      status.textContent = `The fresh exchange could not be computed. Sample ${sampleNumber} has no results. Try “Compute a fresh exchange” again.`
    }
  }

  runBtn.addEventListener('click', render)
  render()

  const scope = el('p', {
    class: 'goodday-sub',
    text: 'This panel compares the peers’ group elements and uses one participant-local transcript per protocol to compute the displayed key schedule and confirmation MACs. It does not send or verify a received MAC. In both protocols, each peer must verify the other peer’s confirmation before treating the exchange as complete.',
  })
  const setup = el('p', {
    class: 'goodday-sub',
    text: `Both examples use one fixed password, a fixed teaching salt and ${DEMO_PBKDF2_ITERS.toLocaleString('en-US')} PBKDF2-HMAC-SHA-256 iterations. This teaching profile feeds PBKDF2 the length-prefixed UTF-8 password, client identity and server identity in that order. It reduces 48 output bytes to w for SPAKE2 and splits 80 output bytes into two 40-byte values before reducing them to w0 and w1 for SPAKE2+. The setup scalars stay fixed while rerunning samples new ephemeral scalars for each handshake.`,
  })
  root.append(scope, setup, runBtn, status, copyStatus, columns, takeaway)
  return root
}
